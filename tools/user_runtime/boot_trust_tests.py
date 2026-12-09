"""Production image trust gates; all archive mutations remain in memory."""
import io
from pathlib import Path
import tarfile
import unittest
import boot_trust as trust

ROOT = Path(__file__).resolve().parents[2]


def volume(change=None):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        trust.add(archive, ROOT)
    if change is None:
        return stream.getvalue()
    source = stream.getvalue()
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(source)) as prior:
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for member in prior.getmembers():
                data = prior.extractfile(member).read() if member.isfile() else None
                member, data = change(member, data)
                if member is not None:
                    archive.addfile(member, None if data is None else io.BytesIO(data))
    return stream.getvalue()


class BootTrustTests(unittest.TestCase):
    def test_reviewed_production_bytes_read_only(self):
        row = trust.audit(volume())
        self.assertEqual(row, dict(path=trust.NAME, bytes=124718,
                                   sha256=trust.SHA256, mode=0o444, test_ca=False))

    def test_reproducible_archive(self):
        self.assertEqual(volume(), volume())

    def test_missing_bundle_rejected(self):
        with self.assertRaises(ValueError):
            trust.audit(volume(lambda m, d: (None, None) if m.name == trust.NAME else (m, d)))

    def test_metadata_only_corruption_rejected(self):
        def change(m, d):
            if m.name == trust.NAME:
                data = bytearray(d); data[45] ^= 1; d = bytes(data)
            return m, d
        with self.assertRaises(ValueError):
            trust.audit(volume(change))

    def test_writable_bundle_rejected(self):
        def change(m, d):
            if m.name == trust.NAME: m.mode = 0o644
            return m, d
        with self.assertRaises(ValueError): trust.audit(volume(change))

    def test_writable_parent_rejected(self):
        def change(m, d):
            if m.name == "etc/tls": m.mode = 0o755
            return m, d
        with self.assertRaises(ValueError): trust.audit(volume(change))

    def test_duplicate_production_source_rejected(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            trust.add(archive, ROOT)
            with self.assertRaises(ValueError): trust.add(archive, ROOT)

    def test_unreviewed_build_source_rejected(self):
        class ForeignSource:
            def __truediv__(self, unused): return self
            def read_bytes(self): return bytes(trust.SIZE)
        with self.assertRaises(ValueError): trust.payload(ForeignSource())

    def test_test_ca_not_in_default_image(self):
        def change(m, d):
            if m.name == trust.NAME: m.name = "etc/tls/test-chain/root.der"
            return m, d
        with self.assertRaises(ValueError): trust.audit(volume(change))

    def test_duplicate_archive_member_rejected(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            trust.add(archive, ROOT)
            archive.addfile(tarfile.TarInfo(trust.NAME))
        with self.assertRaises(ValueError): trust.audit(stream.getvalue())

    def test_symlink_bundle_rejected(self):
        def change(m, d):
            if m.name == trust.NAME:
                m.type, m.linkname, m.size, d = tarfile.SYMTYPE, '/data/roots', 0, None
            return m, d
        with self.assertRaises(ValueError): trust.audit(volume(change))

    def test_test_ca_alongside_production_rejected(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            trust.add(archive, ROOT)
            archive.addfile(tarfile.TarInfo('etc/tls/test-chain/root.der'))
        with self.assertRaises(ValueError): trust.audit(stream.getvalue())

    def test_existing_writable_parent_rejected_at_build(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            parent = tarfile.TarInfo('etc/tls')
            parent.type, parent.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(parent)
            with self.assertRaises(ValueError): trust.add(archive, ROOT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
