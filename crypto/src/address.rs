// Address encoding for Asterias-Q encapsulation keys.
//
// Format:  aq: + base64url_nopad( ek_bytes(1568) || checksum(4) )
// Length:  3 + ceil(1572 × 4/3) = ~2099 chars  (vs 3136 hex chars)
//
// The 4-byte checksum is SHAKE256("aq-addr-v0" || ek_bytes)[0..4].
// It catches transcription errors; ML-KEM key parsing also rejects
// structurally invalid keys as a second line of defence.
//
// Bech32m was the original plan but its BCH polynomial caps out at 1023
// encoded 5-bit groups (~638 bytes), far below ML-KEM-1024's 1568-byte key.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha3::{Shake256, digest::{ExtendableOutput, Update, XofReader}};

use crate::kem::{Ek, ek_from_bytes, ek_to_bytes};

const PREFIX: &str = "aq:";
const EK_LEN: usize = 1568;
const CHECKSUM_LEN: usize = 4;

/// Encode an ML-KEM-1024 encapsulation key as an Asterias-Q address string.
pub fn encode(ek: &Ek) -> String {
    let ek_bytes = ek_to_bytes(ek);
    let mut payload = ek_bytes.clone();
    payload.extend_from_slice(&checksum(&ek_bytes));
    format!("{}{}", PREFIX, URL_SAFE_NO_PAD.encode(&payload))
}

/// Decode an address string into an encapsulation key.
/// Accepts either `aq:...` (new) or legacy hex.
/// Returns `None` for any malformed or invalid input.
pub fn decode(s: &str) -> Option<Ek> {
    if let Some(rest) = s.strip_prefix(PREFIX) {
        decode_aq(rest)
    } else {
        // Legacy hex fallback.
        let bytes = hex::decode(s).ok()?;
        ek_from_bytes(&bytes)
    }
}

fn decode_aq(b64: &str) -> Option<Ek> {
    let payload = URL_SAFE_NO_PAD.decode(b64).ok()?;
    if payload.len() != EK_LEN + CHECKSUM_LEN {
        return None;
    }
    let (ek_bytes, stored_cs) = payload.split_at(EK_LEN);
    if stored_cs != checksum(ek_bytes) {
        return None;
    }
    ek_from_bytes(ek_bytes)
}

fn checksum(ek_bytes: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut h = Shake256::default();
    h.update(b"aq-addr-v0");
    h.update(ek_bytes);
    let mut out = [0u8; CHECKSUM_LEN];
    h.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::generate_keypair;

    #[test]
    fn encode_decode_roundtrip() {
        let (_, ek) = generate_keypair(&[0x42u8; 32]);
        let addr = encode(&ek);
        assert!(addr.starts_with("aq:"), "must start with aq:");
        let recovered = decode(&addr).expect("decode failed");
        assert_eq!(ek_to_bytes(&ek), ek_to_bytes(&recovered));
    }

    #[test]
    fn hex_fallback_still_works() {
        let (_, ek) = generate_keypair(&[0x11u8; 32]);
        let hex_addr = hex::encode(ek_to_bytes(&ek));
        let recovered = decode(&hex_addr).expect("hex decode failed");
        assert_eq!(ek_to_bytes(&ek), ek_to_bytes(&recovered));
    }

    #[test]
    fn wrong_checksum_rejected() {
        let (_, ek) = generate_keypair(&[0x33u8; 32]);
        let mut addr = encode(&ek);
        // Flip the last base64 character to corrupt the checksum.
        let last = addr.pop().unwrap();
        addr.push(if last == 'A' { 'B' } else { 'A' });
        assert!(decode(&addr).is_none());
    }

    #[test]
    fn garbled_input_rejected() {
        assert!(decode("not_an_address").is_none());
        assert!(decode("aq:!!!").is_none());
        assert!(decode("").is_none());
    }

    #[test]
    fn address_length_is_reasonable() {
        let (_, ek) = generate_keypair(&[0x55u8; 32]);
        let addr = encode(&ek);
        // "aq:" + base64url_nopad(1572 bytes) = 3 + 2096 = 2099
        assert_eq!(addr.len(), 3 + (1572 * 4 + 2) / 3, "unexpected length: {}", addr.len());
    }

    #[test]
    fn deterministic() {
        let (_, ek) = generate_keypair(&[0x77u8; 32]);
        assert_eq!(encode(&ek), encode(&ek));
    }
}
