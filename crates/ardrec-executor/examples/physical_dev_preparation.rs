//! Native storage bridge for RUNNER/VM preparation material only.
//!
//! No client execution, journal result, reservation or operational authority.
use ardrec_executor::receipt_material::{
    MAX_CONTENT_BYTES, PrivateMaterialStore, content_reference,
};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{self, Read},
    path::PathBuf,
};

fn validate(raw: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut doc: Value = serde_json::from_slice(raw)?;

    if serde_json::to_vec(&doc)? != raw {
        return Err("noncanonical preparation document".into());
    }

    let expected = [
        ("schema", json!("ardrec-cii-dev-runner-vm-successor-v1")),
        ("scope", json!("DOCUMENTARY_PREPARATION_ONLY")),
        ("architecture", json!("ISOLATED_DEV_RUNNER_GUESTS")),
        ("status", json!("SUCCESSOR_PREPARATION_BOUND")),
        ("operational_authority", json!(false)),
        ("dispatch_allowed", json!(false)),
        ("native_request_created", json!(false)),
        ("native_a5_reserved", json!(0)),
        ("physical_protocol_observations", json!(0)),
        ("technical_a6", json!("ND")),
        ("confirmed_rf", Value::Null),
        ("a9", json!("NOT_PUBLISHED")),
        ("p8", json!("NO-GO")),
        ("exp", json!(0)),
        ("pilot", json!(0)),
        ("runtime_restoration_verified", json!(false)),
        ("operational_isolation_verified", json!(false)),
    ];

    for (key, value) in expected {
        if doc.get(key) != Some(&value) {
            return Err(format!("preparation boundary rejected: {key}").into());
        }
    }

    let services = doc["services"].as_array().ok_or("services required")?;

    if services.len() != 3 {
        return Err("three services required".into());
    }

    for (row, protocol) in services.iter().zip(["ssh", "ftp", "smb"]) {
        if row["protocol"] != protocol
            || row["preparation_verified"] != true
            || row["runtime_parameters_verified"] != false
            || row["technical_eligibility"] != "ND"
            || row["a3_decision"]["combined_guard"] != "FALSO"
            || row["a3_decision"]["dispatch_allowed"] != false
        {
            return Err("service preparation boundary rejected".into());
        }
    }

    let seal = doc
        .as_object_mut()
        .ok_or("object required")?
        .remove("sha256")
        .ok_or("seal required")?;

    let body = serde_json::to_vec(&doc)?;
    let reference = content_reference(&body).ok_or("body size rejected")?;

    if seal.as_str() != reference.strip_prefix("sha256:") {
        return Err("internal seal mismatch".into());
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();

    if args.len() != 3 {
        return Err("three arguments required".into());
    }

    let supports = PathBuf::from(&args[0]);
    let parameters = PathBuf::from(&args[1]);
    let expected = args[2].to_str().ok_or("invalid reference")?;

    let mut raw = Vec::new();

    io::stdin()
        .take((MAX_CONTENT_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;

    if raw.is_empty() || raw.len() > MAX_CONTENT_BYTES {
        return Err("preparation size rejected".into());
    }

    if content_reference(&raw).as_deref() != Some(expected) {
        return Err("external reference mismatch".into());
    }

    validate(&raw)?;

    let store = PrivateMaterialStore::open(&supports, &parameters)?;

    store.put_declared_parameters(expected, &raw)?;

    println!("{expected}");

    Ok(())
}
