//! Signatures of SSH approvals (plan 2026-11-28 "active defence", M6): a paired phone signs its decision with a key
//! kept in the phone's hardware keystore (EC P-256). The agent verifies the signature itself against the keys that an
//! admin confirmed locally – a compromised central server can therefore not approve a login.

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use sha2::{Digest, Sha256};

/// Uncompressed EC point (65 bytes, 0x04 ‖ X ‖ Y) from a P-256 SubjectPublicKeyInfo (DER, 91 bytes) or the point itself
pub fn point(spki_or_point: &[u8]) -> Option<&[u8]> {
    match spki_or_point.len() {
        65 if spki_or_point[0] == 4 => Some(spki_or_point),
        91 if spki_or_point[26] == 4 => Some(&spki_or_point[26..]),
        _ => None,
    }
}

/// Verify an ECDSA P-256 / SHA-256 signature (ASN.1 DER) over `msg`
pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    point(public_key).is_some_and(|p| UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, p).verify(msg, sig).is_ok())
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Pairing code of a device: base32 of SHA-256 over the public key, first 10 characters, as `XXXXX-XXXXX`
pub fn fingerprint(public_key: &[u8]) -> String {
    let h = Sha256::digest(public_key);
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = String::new();
    for b in h.iter() {
        bits = (bits << 8) | *b as u32;
        n += 8;
        while n >= 5 && out.len() < 10 {
            out.push(B32[((bits >> (n - 5)) & 31) as usize] as char);
            n -= 5;
        }
        if out.len() >= 10 {
            break;
        }
    }
    format!("{}-{}", &out[..5], &out[5..10])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    #[test]
    fn sign_and_verify_like_a_phone() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let point = kp.public_key().as_ref().to_vec();
        // Android delivers the key as SubjectPublicKeyInfo: fixed 26-byte prefix for P-256
        let mut spki = hex_prefix();
        spki.extend_from_slice(&point);
        let msg = tyrosd_proto::approval_message("host-1", "abc", "root", "203.0.113.7", true, 1_800_000_000);
        let sig = kp.sign(&rng, msg.as_bytes()).unwrap();
        assert!(verify(&spki, msg.as_bytes(), sig.as_ref()));
        assert!(verify(&point, msg.as_bytes(), sig.as_ref()));
        let other = tyrosd_proto::approval_message("host-1", "abc", "root", "203.0.113.7", false, 1_800_000_000);
        assert!(!verify(&spki, other.as_bytes(), sig.as_ref()), "a deny cannot be turned into an allow");
        assert!(!verify(b"short", msg.as_bytes(), sig.as_ref()));
        let fp = fingerprint(&spki);
        assert_eq!(fp.len(), 11);
        assert_eq!(fp.as_bytes()[5], b'-');
        assert_eq!(fp, fingerprint(&spki), "stable");
        // same value as the central server (DeviceKeys::fingerprint) and RFC 4648 base32
        let v: Vec<u8> = (0..91u8).collect();
        assert_eq!(fingerprint(&v), "LDJJI-WNSCM");
    }

    fn hex_prefix() -> Vec<u8> {
        // SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING (0 unused bits) … }
        vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]
    }
}
