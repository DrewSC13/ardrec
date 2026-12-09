//! ES: almacenamiento nativo de descriptores no ejecutables D05-C.
//! EN: native storage of non-executable D05-C descriptors.
//! No request, authority, executable invocation, or journal event.
use ardrec_executor::receipt_material::{
    MAX_CONTENT_BYTES, PrivateMaterialStore, content_reference,
};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{self, Read},
    path::PathBuf,
};

fn verify(raw: &[u8], expected: &str, configuration: &str) -> Result<(), Box<dyn Error>> {
    if raw.is_empty()
        || content_reference(raw).as_deref() != Some(expected)
        || configuration.len() != 64
        || !configuration
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
    {
        return Err("invalid content identity".into());
    }
    let doc: Value = serde_json::from_slice(raw)?;
    if serde_json::to_vec(&doc)? != raw {
        return Err("noncanonical descriptor".into());
    }
    match doc["schema"].as_str() {
        Some("ardrec-al07-typed-case-profile-1" | "ardrec-al07-typed-case-parameters-1") => {
            if doc["scope"] != "RETAINED_TYPED_MATERIAL_NOT_EXECUTABLE"
                || doc["identity"]["configuration_sha256"] != configuration
            {
                return Err("typed descriptor scope".into());
            }
        }
        Some("ardrec-cii-dev-runner-vm-successor-intent-v1") => {
            if doc["scope"] != "NON_EXECUTABLE_PREPARATION"
                || doc["configuration_sha256"] != configuration
                || !matches!(doc["protocol"].as_str(), Some("ssh" | "ftp" | "smb"))
                || !matches!(
                    doc["slot"].as_str(),
                    Some(
                        "authorization_ref"
                            | "target_ref"
                            | "session_ref"
                            | "resource_ref"
                            | "fixture_digest_ref"
                            | "data_channel_ref"
                            | "share_ref"
                    )
                )
            {
                return Err("intent descriptor scope".into());
            }
        }
        _ => return Err("unsupported descriptor".into()),
    }
    for key in [
        "operational_authority",
        "dispatch_allowed",
        "runtime_parameters_verified",
        "physical_observation",
    ] {
        if doc
            .get(key)
            .is_some_and(|value| value != &Value::Bool(false))
        {
            return Err("descriptor authority promotion".into());
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err("four arguments required".into());
    }
    let supports = PathBuf::from(&args[0]);
    let parameters = PathBuf::from(&args[1]);
    let expected = args[2].to_str().ok_or("invalid reference")?;
    let configuration = args[3].to_str().ok_or("invalid configuration")?;
    let mut raw = Vec::new();
    io::stdin()
        .take((MAX_CONTENT_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    verify(&raw, expected, configuration)?;
    let store = PrivateMaterialStore::open(&supports, &parameters)?;
    store.put_declared_parameters(expected, &raw)?;
    println!(
        "{}",
        json!({"schema":"ardrec-d05c-retained-descriptor-receipt-v1","reference":expected,"bytes":raw.len(),"configuration_sha256":configuration})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (String, Vec<u8>) {
        let cfg = "a".repeat(64);
        let raw = serde_json::to_vec(&json!({"schema":"ardrec-cii-dev-runner-vm-successor-intent-v1","scope":"NON_EXECUTABLE_PREPARATION","configuration_sha256":cfg,"protocol":"ssh","slot":"session_ref","dispatch_allowed":false})).unwrap();
        (cfg, raw)
    }

    #[test]
    fn valid_retained_intent() {
        let (cfg, raw) = sample();
        assert!(verify(&raw, &content_reference(&raw).unwrap(), &cfg).is_ok());
    }

    #[test]
    fn altered_identity_rejected() {
        let (cfg, raw) = sample();
        assert!(verify(&raw, "sha256:bad", &cfg).is_err());
        assert!(verify(&raw, &content_reference(&raw).unwrap(), &"b".repeat(64)).is_err());
    }

    #[test]
    fn promotion_rejected() {
        let (cfg, raw) = sample();
        let mut doc: Value = serde_json::from_slice(&raw).unwrap();
        doc["dispatch_allowed"] = json!(true);
        let revised = serde_json::to_vec(&doc).unwrap();
        assert!(verify(&revised, &content_reference(&revised).unwrap(), &cfg).is_err());
    }
}
