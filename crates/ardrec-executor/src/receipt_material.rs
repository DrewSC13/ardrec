//! Content identity for already captured material; no execution or authority.

use sha2::{Digest, Sha256};

/// Maximum content size shared with the Python R361 material reader.
pub const MAX_CONTENT_BYTES: usize = 1024 * 1024;

/// Derive a canonical content reference from bounded, already captured bytes.
///
/// The reference binds bytes only; it does not prove origin, technical truth,
/// freshness or effective application of parameters. Empty support is valid.
#[must_use]
pub fn content_reference(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_CONTENT_BYTES {
        return None;
    }
    Some(format!("sha256:{:x}", Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::{MAX_CONTENT_BYTES, content_reference};

    #[test]
    fn known_reference() {
        assert_eq!(
            content_reference(b"abc").as_deref(),
            Some("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn empty_support_reference() {
        assert_eq!(
            content_reference(b"").as_deref(),
            Some("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn bounded_reference() {
        assert!(content_reference(&vec![0; MAX_CONTENT_BYTES]).is_some());
        assert!(content_reference(&vec![0; MAX_CONTENT_BYTES + 1]).is_none());
    }
}
