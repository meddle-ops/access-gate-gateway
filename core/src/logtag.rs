//! A short keyed tag of a claimed address, for the denial log (FU-0258, D166).
//!
//! A refused request leaves one log line; repeated refusals by one wallet should be recognisable as such without the log ever holding an address. The tag is
//! `HMAC-SHA-256(key, "access-gate-denial-v1" 0x00 address)` cut to its first four bytes (eight hex characters). The key is a secret of the operator, so nobody
//! who reads the log can test a guess ("was this wallet refused?") against it, and four bytes are too few to recover an address even with the key.
//! HMAC is written out here (RFC 2104) over the `sha2` crate the core already uses, so no dependency is added; the tests check it against RFC 4231.

use sha2::{Digest, Sha256};

/// The block size of SHA-256, in bytes (RFC 2104's `B`).
const BLOCK: usize = 64;
/// The domain label mixed into every tag, so the same key used for another purpose would give other tags.
const LABEL: &[u8] = b"access-gate-denial-v1\0";

/// `HMAC-SHA-256(key, message)` (RFC 2104).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    // A key longer than the block is hashed first; a shorter one is zero-padded.
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        k.iter_mut().zip(hashed.iter()).for_each(|(d, s)| *d = *s);
    } else {
        k.iter_mut().zip(key.iter()).for_each(|(d, s)| *d = *s);
    }
    // The two padded keys: inner (0x36) and outer (0x5c).
    let inner_key: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let outer_key: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    // H((K ^ ipad) || message): the inner hash takes the message.
    let mut inner = Sha256::new();
    inner.update(&inner_key);
    inner.update(message);
    // H((K ^ opad) || inner): the outer hash takes only the inner digest; the second keyed pass is what stops length extension.
    let mut outer = Sha256::new();
    outer.update(&outer_key);
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The tag of a claimed address under `key`: eight lower-case hex characters. The address is used as given (the caller passes the normalised form, so one wallet has one tag).
pub fn claim_tag(key: &[u8], address: &str) -> String {
    // The label, then the address: the label ends in a NUL byte, so no address can be read as part of the label.
    let mut message = LABEL.to_vec();
    message.extend_from_slice(address.as_bytes());
    let mac = hmac_sha256(key, &message);
    // The first four bytes only: a correlator, not an identifier.
    hex::encode(mac.iter().take(4).copied().collect::<Vec<u8>>())
}

/// Unit tests for this module.
#[cfg(test)]
mod tests {
    use super::*;

    /// The RFC 4231 test vectors the HMAC must reproduce (cases 1, 2, 3 and 6: a short key, a text key, a long message and a key longer than the block).
    #[test]
    fn hmac_matches_rfc_4231() {
        // Each case is (key, data, HMAC-SHA-256 in hex) as RFC 4231 section 4 prints it.
        let cases: [(Vec<u8>, Vec<u8>, &str); 4] = [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
        ];
        for (key, msg, want) in cases {
            assert_eq!(hex::encode(hmac_sha256(&key, &msg)), want);
        }
    }

    /// A tag is eight hex characters, stable for one key and address, different for another key or address, and never contains the address.
    #[test]
    fn a_tag_is_short_stable_and_keyed() {
        // A full 64-digit address, the normalised form the caller passes.
        let addr = format!("0x{}", "ab".repeat(32));
        let a = claim_tag(b"key-one-key-one-key-one", &addr);
        assert_eq!(a.len(), 8);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(a, claim_tag(b"key-one-key-one-key-one", &addr));
        // Another key, or another address, gives another tag.
        assert_ne!(a, claim_tag(b"key-two-key-two-key-two", &addr));
        assert_ne!(
            a,
            claim_tag(
                b"key-one-key-one-key-one",
                &format!("0x{}", "ac".repeat(32))
            )
        );
        // The tag is not a piece of the address.
        assert!(!addr.contains(&a) && !a.contains("abab"));
    }
}
