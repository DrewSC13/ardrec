//! Fixed DEV support-byte verification. No paths, sockets or command dispatch.
use ardrec_executor::receipt_material::content_reference;
use serde_json::json;
use std::error::Error;
use std::io::{self, Read};

const LIMIT: usize = 65_536;

fn receipt(input: &[u8]) -> Result<serde_json::Value, &'static str> {
    if input.is_empty() || input.len() > LIMIT {
        return Err("local input length invalid");
    }
    let reference = content_reference(input).ok_or("content length invalid")?;
    let pin = reference.strip_prefix("sha256:").ok_or("invalid prefix")?;
    Ok(json!({
        "schema": "ARDREC-R391-SUPPORT-DIGEST-v1",
        "sha256": pin,
        "bytes": input.len()
    }))
}

fn main() -> Result<(), Box<dyn Error>> {
    if std::env::args_os().count() != 1 {
        return Err("no arguments permitted".into());
    }
    let mut input = Vec::new();
    io::stdin()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut input)?;
    println!("{}", receipt(&input)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LIMIT, receipt};

    #[test]
    fn known_digest() {
        let r = receipt(b"abc").expect("known input");
        assert_eq!(
            r["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(r["bytes"], 3);
    }

    #[test]
    fn empty_is_rejected() {
        assert!(receipt(b"").is_err());
    }

    #[test]
    fn bounded_input() {
        assert!(receipt(&vec![0; LIMIT]).is_ok());
        assert!(receipt(&vec![0; LIMIT + 1]).is_err());
    }
}
