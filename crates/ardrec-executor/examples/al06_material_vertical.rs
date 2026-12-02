//! Fixed local software fixture: persisted material -> native journal -> readback.
//! No service, command, network, credential or operational observation.
use ardrec_executor::{
    journal::{Recorded, TechnicalJournal},
    messages::{MAX_MESSAGE_BYTES, encode_message},
    receipt_material::{PrivateMaterialStore, content_reference, record_persisted_result},
};
use serde_json::{Value, json};
use std::{
    error::Error,
    io::{self, Read},
    path::PathBuf,
};

const DECLARED: &[u8] = b"ardrec dev declared descriptor";
const EFFECTIVE: &[u8] = b"ardrec dev effective descriptor";
const STDOUT: &[u8] = b"ardrec dev stdout";
const SUPPORT: &[u8] = b"ardrec dev support";

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(args.next().ok_or("private fixture root required")?);
    if args.next().is_some() || !root.is_absolute() {
        return Err("exactly one absolute fixture root required".into());
    }
    let mut query = Vec::new();
    io::stdin()
        .take((MAX_MESSAGE_BYTES + 1) as u64)
        .read_to_end(&mut query)?;
    if query.len() > MAX_MESSAGE_BYTES {
        return Err("query too large".into());
    }
    let fixtures: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/messages-temporal-v1.json"
    )))?;
    let mut request = fixtures["request"].clone();
    request["payload"]["parameters_reference"] = json!(content_reference(DECLARED));
    let request_bytes = encode_message(&request)?;
    let store = PrivateMaterialStore::open(&root.join("supports"), &root.join("parameters"))?;
    store.put_declared_parameters(
        request["payload"]["parameters_reference"]
            .as_str()
            .ok_or("reference")?,
        DECLARED,
    )?;
    let path = root.join("journal");
    let mut journal = TechnicalJournal::create(&path)?;
    if journal.register(&request_bytes)? != Recorded::New {
        return Err("fresh journal required".into());
    }
    let mut report = fixtures["result_completed"].clone();
    report["payload"]["snapshot"]["journal_reference"] =
        journal.snapshot("ATT-1")?["journal_reference"].clone();
    let outcome = &mut report["payload"]["outcome"];
    outcome["effective_parameters_reference"] = json!(content_reference(EFFECTIVE));
    outcome["stdout_reference"] = json!(content_reference(STDOUT));
    outcome["stderr_reference"] = json!(content_reference(b""));
    outcome["supports"] = json!([content_reference(SUPPORT)]);
    let raw = encode_message(&report)?;
    if record_persisted_result(
        &store,
        &mut journal,
        &raw,
        EFFECTIVE,
        STDOUT,
        b"",
        &[SUPPORT],
    )
    .map_err(|_| io::Error::other("fixture persisted result rejected"))?
        != Recorded::New
    {
        return Err("fresh result required".into());
    }
    drop(journal);
    drop(store);
    let mut journal = TechnicalJournal::open(&path)?;
    let recovered = journal.result("ATT-1")?.ok_or("missing recovered result")?;
    if recovered != raw {
        return Err("result readback mismatch".into());
    }
    let response = if query.is_empty() {
        None
    } else {
        let answer = journal.answer(&query, "ANSWER-AL06", "2026-10-19T12:00:30Z")?;
        if answer.result.as_ref() != Some(&raw) || answer.replay {
            return Err("answer mismatch".into());
        }
        let n = journal.sequence()?;
        drop(journal);
        journal = TechnicalJournal::open(&path)?;
        let replay = journal.answer(&query, "IGNORED-ID", "2026-10-20T00:00:00Z")?;
        if !replay.replay
            || replay.response != answer.response
            || replay.result != answer.result
            || journal.sequence()? != n
        {
            return Err("answer replay mismatch".into());
        }
        Some(String::from_utf8(answer.response)?)
    };
    println!(
        "{}",
        json!({"scope":"FIXED_SOFTWARE_FIXTURE_ONLY", "request":String::from_utf8(request_bytes)?,
        "result":String::from_utf8(recovered)?, "response":response, "sequence":journal.sequence()?,
        "operational_dispatch":false, "p8":"NO-GO"})
    );
    Ok(())
}
