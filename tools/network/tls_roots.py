"""Inspect the pinned Mozilla NSS server-auth root source without host trust-store inputs."""
from __future__ import annotations
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import textwrap
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "target/network-guest-build-cache/native/tls-roots"
SOURCE = CACHE / "certdata.txt"
NSS_TAG = "NSS_3_135_RTM"
SOURCE_URL = (
    "https://hg.mozilla.org/projects/nss/raw-file/" + NSS_TAG
    + "/lib/ckfw/builtins/certdata.txt"
)
SOURCE_SHA256 = "6d177e33ab54b338edfee24dc3868585833636716a320a725137ab4a15927292"
OCTAL_PARTS = re.compile(rb"(?:\\[0-7]{3})+")
ATTRIBUTE = re.compile(rb"(CKA_[A-Z0-9_]+) ([A-Z0-9_+]+)(?: (.*))?")


def require(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def source_bytes(fetch: bool) -> bytes:
    if not SOURCE.is_file():
        require(fetch, "pinned NSS source is absent; pass --fetch")
        CACHE.mkdir(parents=True, exist_ok=True)
        downloaded = urllib.request.urlopen(SOURCE_URL, timeout=60).read()
        require(hashlib.sha256(downloaded).hexdigest() == SOURCE_SHA256,
                "downloaded pinned NSS source hash mismatch")
        SOURCE.write_bytes(downloaded)
    data = SOURCE.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SOURCE_SHA256, "pinned NSS source hash mismatch")
    return data


def objects(data: bytes) -> list[tuple[str, dict[str, bytes | str]]]:
    require(data.startswith(b"#\n# This Source Code Form"), "unexpected NSS certdata header")
    lines = data.splitlines()
    require(b"BEGINDATA" in lines, "NSS source has no BEGINDATA marker")
    starts = [i for i, line in enumerate(lines)
              if line.startswith(b"CKA_CLASS CK_OBJECT_CLASS CKO_")]
    result = []
    markers = set()
    for index, start in enumerate(starts):
        stop = starts[index + 1] if index + 1 < len(starts) else len(lines)
        marker = lines[start].split()[-1].decode("ascii")
        require(marker in {"CKO_CERTIFICATE", "CKO_NSS_TRUST", "CKO_NSS_BUILTIN_ROOT_LIST"},
                "unexpected NSS object class: " + marker)
        require(marker != "CKO_NSS_BUILTIN_ROOT_LIST" or marker not in markers,
                "duplicate NSS root-list object")
        markers.add(marker)
        attrs: dict[str, bytes | str] = {}
        at = start + 1
        while at < stop:
            current = lines[at]
            if not current or current.startswith(b"#"):
                at += 1
                continue
            match = ATTRIBUTE.fullmatch(current)
            require(match is not None, "malformed NSS object line %d" % (at + 1))
            raw_name, raw_kind, raw_value = match.groups()
            name, kind = raw_name.decode("ascii"), raw_kind.decode("ascii")
            require(name not in attrs, "duplicate NSS object attribute: " + name)
            value = (raw_value or b"").decode("utf-8")
            at += 1
            if kind == "MULTILINE_OCTAL":
                encoded = bytearray()
                while at < stop and lines[at] != b"END":
                    octal = lines[at]
                    require(OCTAL_PARTS.fullmatch(octal) is not None,
                            "malformed NSS octal byte line %d" % (at + 1))
                    for part in re.findall(rb"\\([0-7]{3})", octal):
                        encoded.append(int(part, 8))
                    at += 1
                require(at < stop, "unterminated NSS octal attribute: " + name)
                require(encoded, "empty NSS octal attribute: " + name)
                at += 1
                attrs[name] = bytes(encoded)
            elif kind == "UTF8" and value.startswith('"') and value.endswith('"'):
                require(len(value) >= 2 and '"' not in value[1:-1]
                        and "\\" not in value[1:-1], "unsupported NSS UTF8 escaping: " + name)
                attrs[name] = value[1:-1]
            else:
                require(kind in {"CK_BBOOL", "CK_TRUST", "CK_OBJECT_CLASS",
                                 "CK_CERTIFICATE_TYPE", "CK_DATE"}
                        and value and re.fullmatch(r"[A-Z0-9_]+", value),
                        "unsupported NSS attribute encoding: " + name)
                attrs[name] = value
        result.append((marker, attrs))
    require(len(result) == 335 and sum(k == "CKO_CERTIFICATE" for k, _ in result) == 167
            and sum(k == "CKO_NSS_TRUST" for k, _ in result) == 167
            and sum(k == "CKO_NSS_BUILTIN_ROOT_LIST" for k, _ in result) == 1,
            "pinned NSS object roster changed")
    return result


def inspect(data: bytes) -> dict[str, object]:
    parsed = objects(data)
    certs: dict[bytes, dict[str, bytes | str]] = {}
    trusts = []
    for kind, attrs in parsed:
        if kind == "CKO_CERTIFICATE":
            der = attrs.get("CKA_VALUE")
            require(isinstance(der, bytes) and der,
                    "NSS certificate without DER value: " + str(attrs.get("CKA_LABEL", "<unlabeled>")))
            require(all(isinstance(attrs.get(field), bytes) and attrs[field]
                        for field in ("CKA_SUBJECT", "CKA_ISSUER", "CKA_SERIAL_NUMBER")),
                    "NSS certificate identity fields are incomplete")
            key = hashlib.sha1(der).digest()
            require(key not in certs, "duplicate NSS certificate SHA-1 identity")
            certs[key] = attrs
        elif kind == "CKO_NSS_TRUST":
            cert_hash = attrs.get("CKA_CERT_SHA1_HASH")
            require(isinstance(cert_hash, bytes) and len(cert_hash) == 20, "bad NSS trust certificate hash")
            require(isinstance(attrs.get("CKA_ISSUER"), bytes)
                    and isinstance(attrs.get("CKA_SERIAL_NUMBER"), bytes),
                    "NSS trust identity fields are incomplete")
            require(not any(existing[0] == cert_hash for existing in trusts),
                    "duplicate NSS trust object identity")
            trusts.append((cert_hash, attrs))
    require(certs and trusts, "NSS source has no certificate or trust objects")
    matched = []
    unmatched = []
    for cert_hash, trust in trusts:
        cert = certs.get(cert_hash)
        if cert is None:
            unmatched.append(cert_hash.hex())
            continue
        require(trust.get("CKA_ISSUER") == cert.get("CKA_ISSUER")
                and trust.get("CKA_SERIAL_NUMBER") == cert.get("CKA_SERIAL_NUMBER"),
                "NSS trust issuer/serial does not match its certificate hash")
        matched.append({
            "label": cert.get("CKA_LABEL", ""),
            "sha256": hashlib.sha256(cert["CKA_VALUE"]).hexdigest(),
            "server_auth": trust.get("CKA_TRUST_SERVER_AUTH", ""),
            "distrust_after_der": (base64.b64encode(cert["CKA_NSS_SERVER_DISTRUST_AFTER"]).decode("ascii")
                                   if isinstance(cert.get("CKA_NSS_SERVER_DISTRUST_AFTER"), bytes)
                                   else None),
        })
    return {
        "schema": "elara.nss-root-source-inspection.v1",
        "source_url": SOURCE_URL,
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "certificates": len(certs),
        "trust_objects": len(trusts),
        "matched_trust_objects": len(matched),
        "unmatched_trust_sha1": unmatched,
        "server_auth_values": {
            value: sum(row["server_auth"] == value for row in matched)
            for value in sorted({row["server_auth"] for row in matched})
        },
        "trusted_server_auth_count": sum(
            row["server_auth"] == "CKT_NSS_TRUSTED_DELEGATOR" for row in matched),
        "server_auth_distrust_after_count": sum(
            row["server_auth"] == "CKT_NSS_TRUSTED_DELEGATOR"
            and row["distrust_after_der"] is not None for row in matched),
    }


def distrust_after(value: bytes | str | None) -> str | None:
    if value is None or value == "CK_FALSE":
        return None
    require(isinstance(value, bytes) and bool(value), "unexpected NSS distrust-after type")
    raw = value.decode("ascii")
    require(len(raw) == 13 and raw[12] == "Z" and raw[:12].isdigit(),
            "unexpected NSS distrust-after date encoding")
    year = int(raw[:2])
    year += 2000 if year < 50 else 1900
    parsed = datetime(year, int(raw[2:4]), int(raw[4:6]), int(raw[6:8]),
                      int(raw[8:10]), int(raw[10:12]), tzinfo=timezone.utc)
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def bundle(data: bytes) -> tuple[dict[str, object], bytes, bytes, bytes, bytes]:
    parsed = objects(data)
    certs: dict[bytes, dict[str, bytes | str]] = {}
    trusts = []
    for kind, attrs in parsed:
        if kind == "CKO_CERTIFICATE":
            der = attrs.get("CKA_VALUE")
            require(isinstance(der, bytes) and der, "NSS certificate without DER value")
            key = hashlib.sha1(der).digest()
            require(key not in certs, "duplicate NSS certificate SHA-1 identity")
            certs[key] = attrs
        elif kind == "CKO_NSS_TRUST":
            key = attrs.get("CKA_CERT_SHA1_HASH")
            require(isinstance(key, bytes) and len(key) == 20, "bad NSS trust certificate hash")
            require(not any(existing[0] == key for existing in trusts),
                    "duplicate NSS trust object identity")
            trusts.append((key, attrs))
    require(len(certs) == 167 and len(trusts) == 167, "pinned NSS trust roster changed")
    roots = []
    for cert_hash, trust in trusts:
        if trust.get("CKA_TRUST_SERVER_AUTH") != "CKT_NSS_TRUSTED_DELEGATOR":
            continue
        cert = certs.get(cert_hash)
        require(cert is not None, "trusted NSS certificate is missing")
        require(trust.get("CKA_ISSUER") == cert.get("CKA_ISSUER")
                and trust.get("CKA_SERIAL_NUMBER") == cert.get("CKA_SERIAL_NUMBER"),
                "NSS trust issuer/serial does not match its certificate hash")
        der = cert["CKA_VALUE"]
        require(isinstance(der, bytes), "trusted NSS certificate has no DER")
        roots.append({"label": cert.get("CKA_LABEL", ""), "der": der,
                      "sha256": hashlib.sha256(der).hexdigest(),
                      "distrust_after": distrust_after(cert.get("CKA_NSS_SERVER_DISTRUST_AFTER"))})
    roots.sort(key=lambda row: row["sha256"])
    require(len(roots) == 113 and len({row["sha256"] for row in roots}) == 113,
            "pinned NSS server-auth root roster changed")
    pem = b"".join(
        b"-----BEGIN CERTIFICATE-----\n"
        + textwrap.fill(base64.b64encode(row["der"]).decode("ascii"), 64).encode("ascii")
        + b"\n-----END CERTIFICATE-----\n"
        for row in roots
    )
    index = bytearray(b"ETR1" + len(roots).to_bytes(2, "big"))
    store = bytearray(b"ETB1" + len(roots).to_bytes(2, "big"))
    for row in roots:
        cutoff = (int(datetime.strptime(row["distrust_after"], "%Y-%m-%dT%H:%M:%SZ")
                     .replace(tzinfo=timezone.utc).timestamp())
                  if row["distrust_after"] else 0)
        fingerprint = bytes.fromhex(row["sha256"])
        der = row["der"]
        index.extend(fingerprint)
        index.extend(cutoff.to_bytes(8, "big"))
        store.extend(fingerprint)
        store.extend(cutoff.to_bytes(8, "big"))
        store.extend(len(der).to_bytes(2, "big"))
        store.extend(der)
    store_hash = hashlib.sha256(store).digest()
    header = (
        "#ifndef ELARA_TLS_ROOT_STORE_H\n#define ELARA_TLS_ROOT_STORE_H\n"
        "#define EL_TLS_ROOT_COUNT %dU\n#define EL_TLS_ROOT_STORE_BYTES %dU\n"
        "static const unsigned char el_tls_root_store_sha256[32]={%s};\n#endif\n"
        % (len(roots), len(store), ",".join("0x%02x" % byte for byte in store_hash))
    ).encode("ascii")
    manifest = {
        "schema": "elara.tls-root-store.v1",
        "source": {"project": "Mozilla NSS", "tag": NSS_TAG,
                   "url": SOURCE_URL, "sha256": hashlib.sha256(data).hexdigest()},
        "policy": "CKA_TRUST_SERVER_AUTH=CKT_NSS_TRUSTED_DELEGATOR",
        "root_count": len(roots),
        "roots": [{"label": row["label"], "sha256_der": row["sha256"],
                   "distrust_after": row["distrust_after"]} for row in roots],
        "pem_sha256": hashlib.sha256(pem).hexdigest(),
        "pem_bytes": len(pem),
        "index_sha256": hashlib.sha256(index).hexdigest(),
        "index_bytes": len(index),
        "store_sha256": store_hash.hex(),
        "store_bytes": len(store),
        "header_sha256": hashlib.sha256(header).hexdigest(),
    }
    return manifest, pem, bytes(index), bytes(store), header


def parser_self_test(data: bytes) -> int:
    cases = 0
    objects(data)
    cases += 1
    mutants = [
        (data.replace(b"\\060\\127", b"\\060X\\127", 1), "octal"),
        (data.replace(b"CKA_TOKEN CK_BBOOL CK_TRUE", b"CKA_TOKEN CK_BBOOL CK_TRUE\nCKA_TOKEN CK_BBOOL CK_TRUE", 1), "duplicate"),
        (data.replace(b"CKO_NSS_TRUST\n", b"CKO_UNKNOWN\n", 1), "object-class"),
    ]
    for candidate, name in mutants:
        try:
            objects(candidate)
        except RuntimeError:
            cases += 1
        else:
            raise RuntimeError("strict NSS parser accepted malformed " + name + " input")
    try:
        distrust_after("CK_FALSE")
        cases += 1
        distrust_after("unexpected")
    except RuntimeError:
        cases += 1
    else:
        raise RuntimeError("unexpected NSS distrust-after encoding accepted")
    return cases


def export_bundle(data: bytes, output: Path) -> dict[str, object]:
    manifest, pem, index, store, header = bundle(data)
    output.mkdir(parents=True, exist_ok=True)
    (output / "server-auth-roots.pem").write_bytes(pem)
    (output / "server-auth-roots.idx").write_bytes(index)
    (output / "server-auth-roots.bin").write_bytes(store)
    (output / "root_store.h").write_bytes(header)
    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_bundle(data: bytes, source_dir: Path) -> dict[str, object]:
    expected, pem, index, store, header = bundle(data)
    actual_manifest = json.loads((source_dir / "manifest.json").read_text(encoding="utf-8"))
    actual_pem = (source_dir / "server-auth-roots.pem").read_bytes()
    actual_index = (source_dir / "server-auth-roots.idx").read_bytes()
    actual_store = (source_dir / "server-auth-roots.bin").read_bytes()
    actual_header = (source_dir / "root_store.h").read_bytes()
    require(actual_manifest == expected, "root manifest differs from pinned NSS source")
    require(actual_pem == pem, "root PEM differs from pinned NSS source")
    require(actual_index == index, "root metadata index differs from pinned NSS source")
    require(actual_store == store, "root DER store differs from pinned NSS source")
    require(actual_header == header, "root store pin header differs from pinned NSS source")
    return {"status": "verified", "root_count": expected["root_count"],
            "distrust_after_count": sum(row["distrust_after"] is not None
                                         for row in expected["roots"]),
            "pem_bytes": len(pem), "pem_sha256": expected["pem_sha256"],
            "index_bytes": len(index), "index_sha256": expected["index_sha256"],
            "store_bytes": len(store), "store_sha256": expected["store_sha256"],
            "source_sha256": expected["source"]["sha256"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--export", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    require(not (args.export and args.verify), "choose one operation")
    data = source_bytes(args.fetch)
    result = ({"status": "parser_self_test_passed", "cases": parser_self_test(data)} if args.self_test else
              export_bundle(data, args.export) if args.export else
              verify_bundle(data, args.verify) if args.verify else inspect(data))
    if args.export:
        result = {"status": "exported", "root_count": result["root_count"],
                  "distrust_after_count": sum(row["distrust_after"] is not None
                                               for row in result["roots"]),
                  "pem_bytes": result["pem_bytes"], "pem_sha256": result["pem_sha256"],
                  "index_bytes": result["index_bytes"], "index_sha256": result["index_sha256"],
                  "store_bytes": result["store_bytes"], "store_sha256": result["store_sha256"],
                  "source_sha256": result["source"]["sha256"]}
    print(json.dumps(result, ensure_ascii=False, indent=2))
