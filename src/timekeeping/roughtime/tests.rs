use super::*;
use core::{assert, assert_eq};
use ed25519_dalek::{Signer, SigningKey};
use std::{vec, vec::Vec};

fn encode(mut fields: Vec<([u8; 4], Vec<u8>)>) -> Vec<u8> {
    fields.sort_by_key(|(name, _)| tag(name));
    let count = fields.len();
    let mut out = vec![0; count * 8];
    out[..4].copy_from_slice(&(count as u32).to_le_bytes());
    let mut offset = 0u32;
    for (i, (name, value)) in fields.into_iter().enumerate() {
        if i != 0 {
            out[4 * i..4 * i + 4].copy_from_slice(&offset.to_le_bytes());
        }
        out[4 * count + 4 * i..4 * count + 4 * i + 4].copy_from_slice(&name);
        offset += value.len() as u32;
        out.extend_from_slice(&value);
    }
    out
}
fn signed(key: &SigningKey, context: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut message = context.to_vec();
    message.extend_from_slice(bytes);
    key.sign(&message).to_bytes().to_vec()
}
fn fixture(version: u32, midpoint: u64, radius: u32, index: u32, sibling: bool) -> Vec<u8> {
    let key = SigningKey::from_bytes(&[7; 32]);
    let online = SigningKey::from_bytes(&[8; 32]);
    let delegation = encode(vec![
        (*b"MINT", 100u64.to_le_bytes().to_vec()),
        (*b"MAXT", 200u64.to_le_bytes().to_vec()),
        (*b"PUBK", online.verifying_key().to_bytes().to_vec()),
    ]);
    let cert = encode(vec![
        (*b"SIG\0", signed(&key, CERT_CONTEXT, &delegation)),
        (*b"DELE", delegation),
    ]);
    let leaf = hash(&[&[0], &[9; 32]]);
    let other = [11; 32];
    let root = if sibling {
        if index & 1 == 0 {
            hash(&[&[1], &leaf[..32], &other])
        } else {
            hash(&[&[1], &other, &leaf[..32]])
        }
    } else {
        leaf
    };
    let response = encode(vec![
        (*b"MIDP", midpoint.to_le_bytes().to_vec()),
        (*b"RADI", radius.to_le_bytes().to_vec()),
        (*b"ROOT", root[..32].to_vec()),
    ]);
    let reply = encode(vec![
        (*b"SIG\0", signed(&online, RESPONSE_CONTEXT, &response)),
        (*b"SREP", response),
        (*b"CERT", cert),
        (*b"VER\0", version.to_le_bytes().to_vec()),
        (*b"NONC", vec![9; 32]),
        (*b"INDX", index.to_le_bytes().to_vec()),
        (*b"PATH", if sibling { other.to_vec() } else { vec![] }),
    ]);
    let mut out = b"ROUGHTIM".to_vec();
    out.extend_from_slice(&(reply.len() as u32).to_le_bytes());
    out.extend(reply);
    out
}
fn key() -> [u8; 32] {
    SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes()
}
fn policy() -> Policy {
    Policy {
        max_radius_seconds: 5,
        max_round_trip_ns: 2_000_000_000,
    }
}
fn check(packet: &[u8]) -> Result<Verified, Error> {
    verify(&key(), &[9; 32], packet, 123, policy())
}

fn weak_online_fixture() -> Vec<u8> {
    let root = SigningKey::from_bytes(&[7; 32]);
    let weak_online = [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    let nonce = [9; 32];
    let delegation = encode(vec![
        (*b"MINT", 100u64.to_le_bytes().to_vec()),
        (*b"MAXT", 200u64.to_le_bytes().to_vec()),
        (*b"PUBK", weak_online.to_vec()),
    ]);
    let cert = encode(vec![
        (*b"SIG\0", signed(&root, CERT_CONTEXT, &delegation)),
        (*b"DELE", delegation),
    ]);
    let leaf = hash(&[&[0], &nonce]);
    let response = encode(vec![
        (*b"MIDP", 150u64.to_le_bytes().to_vec()),
        (*b"RADI", 1u32.to_le_bytes().to_vec()),
        (*b"ROOT", leaf[..32].to_vec()),
    ]);
    // The identity point and zero scalar form the weak-key forgery for the
    // delegated low-order public key. Only strict verification rejects it.
    let mut forged = vec![0; 64];
    forged[0] = 1;
    let reply = encode(vec![
        (*b"SIG\0", forged),
        (*b"SREP", response),
        (*b"CERT", cert),
        (*b"VER\0", DRAFT11.to_le_bytes().to_vec()),
        (*b"NONC", nonce.to_vec()),
        (*b"INDX", 0u32.to_le_bytes().to_vec()),
        (*b"PATH", vec![]),
    ]);
    let mut packet = b"ROUGHTIM".to_vec();
    packet.extend_from_slice(&(reply.len() as u32).to_le_bytes());
    packet.extend(reply);
    packet
}

#[test]
fn weak_delegated_key_requires_strict_signature_verification() {
    assert_eq!(
        verify(&key(), &[9; 32], &weak_online_fixture(), 123, policy()),
        Err(Error::InvalidSignature),
        "strict verification must reject an otherwise forgeable weak delegated key"
    );
}

#[test]
fn signed_versions_and_both_merkle_directions() {
    for version in [DRAFT08, DRAFT11] {
        for (index, sibling) in [(0, false), (0, true), (1, true)] {
            let value = check(&fixture(version, 150, 1, index, sibling)).unwrap();
            assert_eq!(value.midpoint_seconds(), 150);
            assert_eq!(value.uncertainty_ns(), Ok(1_000_000_123));
            assert_eq!(value.version(), version);
            assert_ne!(value.provenance(), [0; 32]);
        }
    }
}

#[test]
fn padded_request_matches_numeric_tag_order_and_server_identity() {
    let request = request(&key(), &[9; 32]).unwrap();
    assert_eq!(request.len(), REQUEST_BYTES);
    assert_eq!(&request[..8], b"ROUGHTIM");
    assert_eq!(word(&request[8..12]), Ok(1012));
    let message = Message::parse(&request[12..]).unwrap();
    assert_eq!(message.get(b"NONC"), Ok(&[9u8; 32][..]));
    assert_eq!(message.get(b"SRV\0"), Ok(&hash(&[&[0xff], &key()])[..32]));
    assert_eq!(
        message.get(b"VER\0").unwrap(),
        &[11, 0, 0, 128, 8, 0, 0, 128]
    );
    assert!(message.get(b"ZZZZ").unwrap().iter().all(|b| *b == 0));
    assert_eq!(super::request(&key(), &[0; 32]), Err(Error::InvalidPolicy));
    assert_eq!(super::request(&[0; 32], &[9; 32]), Err(Error::InvalidKey));
}

#[test]
fn signatures_nonce_server_and_proof_are_necessary() {
    let valid = fixture(DRAFT11, 150, 1, 1, true);
    // Every single byte belongs to framing, a required field, or signed/proven data.
    for at in 0..valid.len() {
        let mut broken = valid.clone();
        broken[at] ^= 0x40;
        assert!(check(&broken).is_err(), "accepted tampered byte {at}");
    }
    assert_eq!(
        verify(&key(), &[10; 32], &valid, 1, policy()),
        Err(Error::NonceMismatch)
    );
    let wrong_key = SigningKey::from_bytes(&[10; 32]).verifying_key().to_bytes();
    assert_eq!(
        verify(&wrong_key, &[9; 32], &valid, 1, policy()),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        check(&fixture(DRAFT11, 150, 1, 2, true)),
        Err(Error::InvalidProof)
    );
    assert_eq!(
        check(&fixture(DRAFT11, 150, 1, 1, false)),
        Err(Error::InvalidProof)
    );
}

#[test]
fn radius_delay_and_delegation_cover_the_whole_interval() {
    assert_eq!(
        check(&fixture(DRAFT11, 150, 6, 0, false)),
        Err(Error::Uncertain)
    );
    assert_eq!(
        check(&fixture(DRAFT11, 100, 1, 0, false)),
        Err(Error::DelegationRange)
    );
    assert_eq!(
        check(&fixture(DRAFT11, 200, 1, 0, false)),
        Err(Error::DelegationRange)
    );
    assert_eq!(
        check(&fixture(DRAFT11, 0, 1, 0, false)),
        Err(Error::DelegationRange)
    );
    let packet = fixture(DRAFT11, 150, 1, 0, false);
    assert!(verify(&key(), &[9; 32], &packet, 2_000_000_000, policy()).is_ok());
    assert_eq!(
        verify(&key(), &[9; 32], &packet, 2_000_000_001, policy()),
        Err(Error::Uncertain)
    );
    assert_eq!(
        check(&fixture(0, 150, 1, 0, false)),
        Err(Error::UnsupportedVersion)
    );
}

#[test]
fn malformed_inputs_are_bounded_and_never_panic() {
    let valid = fixture(DRAFT11, 150, 1, 0, false);
    for length in 0..valid.len() {
        assert!(check(&valid[..length]).is_err());
    }
    for count in [0u32, 33, u32::MAX] {
        let mut broken = valid.clone();
        broken[12..16].copy_from_slice(&count.to_le_bytes());
        assert_eq!(check(&broken), Err(Error::Malformed));
    }
    assert_eq!(
        check(&vec![0; MAX_RESPONSE_BYTES + 4]),
        Err(Error::Malformed)
    );
    let mut seed = 0x12345678u32;
    for size in 0..=MAX_RESPONSE_BYTES {
        let bytes: Vec<u8> = (0..size)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        assert!(check(&bytes).is_err());
    }
}
