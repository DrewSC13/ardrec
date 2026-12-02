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

/// Error al vincular material capturado con un resultado / Material binding error.
#[derive(Debug)]
pub enum MaterialRecordError {
    /// Resultado fuera del contrato o referencias incompatibles.
    InvalidMaterial,
    /// Rechazo del diario nativo, incluido un fallo de almacenamiento.
    Journal(crate::journal::JournalError),
}

/// Verify content references before submitting a complete result to the native journal.
///
/// The caller supplies already captured bytes; this function neither executes a service
/// nor writes material files. The existing journal validates the request correlation,
/// commits the original result, and supports exact replay. No physical origin is certified.
/// The legacy `record_report` entry point remains unchanged.
pub fn record_content_result(
    journal: &mut crate::journal::TechnicalJournal,
    raw: &[u8],
    effective: &[u8],
    stdout: &[u8],
    stderr: &[u8],
    supports: &[&[u8]],
) -> Result<crate::journal::Recorded, MaterialRecordError> {
    use MaterialRecordError::InvalidMaterial;
    let message = crate::messages::decode_message(raw).map_err(|_| InvalidMaterial)?;
    let snapshot = &message["payload"]["snapshot"];
    let outcome = &message["payload"]["outcome"];
    if message["schema_version"] != "2.0"
        || message["message_type"] != "execution_result"
        || message["scope"] != "attempt"
        || snapshot["phase"] != "completed"
        || snapshot["cleanup"]["status"] != "completed"
        || snapshot["result"]["status"] != "DISPONIBLE"
        || outcome["stdout_truncated"] != false
        || outcome["stderr_truncated"] != false
        || effective.is_empty()
        || supports.is_empty()
        || supports.len() > 1024
    {
        return Err(InvalidMaterial);
    }
    let mut total = 0usize;
    for data in [effective, stdout, stderr]
        .into_iter()
        .chain(supports.iter().copied())
    {
        if data.len() > MAX_CONTENT_BYTES {
            return Err(InvalidMaterial);
        }
        total = total.checked_add(data.len()).ok_or(InvalidMaterial)?;
        if total > 64 * MAX_CONTENT_BYTES {
            return Err(InvalidMaterial);
        }
    }
    for (key, data) in [
        ("effective_parameters_reference", effective),
        ("stdout_reference", stdout),
        ("stderr_reference", stderr),
    ] {
        let reference = content_reference(data).ok_or(InvalidMaterial)?;
        if outcome[key].as_str() != Some(reference.as_str()) {
            return Err(InvalidMaterial);
        }
    }
    let mut references = std::collections::BTreeSet::new();
    for data in supports {
        if !references.insert(content_reference(data).ok_or(InvalidMaterial)?) {
            return Err(InvalidMaterial);
        }
    }
    let declared = outcome["supports"].as_array().ok_or(InvalidMaterial)?;
    if declared.len() != references.len()
        || declared
            .iter()
            .any(|value| !value.as_str().is_some_and(|s| references.contains(s)))
    {
        return Err(InvalidMaterial);
    }
    journal
        .record_report(raw)
        .map_err(MaterialRecordError::Journal)
}

#[cfg(test)]
mod bound_tests {
    use super::{MaterialRecordError, content_reference, record_content_result};
    use crate::journal::{Recorded, TechnicalJournal};
    use crate::messages::encode_message;
    use serde_json::{Value, json};
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture(name: &str) -> Value {
        let data: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/messages-temporal-v1.json"
        )))
        .unwrap();
        data[name].clone()
    }
    fn setup() -> (Directory, TechnicalJournal, Value) {
        let directory = Directory(std::env::temp_dir().join(format!(
            "ardrec-bound-material-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let mut journal = TechnicalJournal::create(directory.0.join("store")).unwrap();
        journal
            .register(&encode_message(&fixture("request")).unwrap())
            .unwrap();
        let mut report = fixture("result_completed");
        report["payload"]["snapshot"]["journal_reference"] =
            journal.snapshot("ATT-1").unwrap()["journal_reference"].clone();
        let outcome = &mut report["payload"]["outcome"];
        outcome["effective_parameters_reference"] = json!(content_reference(b"parameters"));
        outcome["stdout_reference"] = json!(content_reference(b"stdout"));
        outcome["stderr_reference"] = json!(content_reference(b""));
        outcome["supports"] = json!([content_reference(b"support")]);
        (directory, journal, report)
    }
    fn record(
        journal: &mut TechnicalJournal,
        report: &Value,
        effective: &[u8],
        stdout: &[u8],
        supports: &[&[u8]],
    ) -> Result<Recorded, MaterialRecordError> {
        record_content_result(
            journal,
            &encode_message(report).unwrap(),
            effective,
            stdout,
            b"",
            supports,
        )
    }
    fn rejected(result: Result<Recorded, MaterialRecordError>, journal: &TechnicalJournal) {
        assert!(matches!(result, Err(MaterialRecordError::InvalidMaterial)));
        assert_eq!(journal.sequence().unwrap(), 1);
        assert!(journal.result("ATT-1").unwrap().is_none());
    }

    #[test]
    fn bound_result_recovery_and_reconciliation() {
        let (directory, mut journal, report) = setup();
        let raw = encode_message(&report).unwrap();
        assert_eq!(
            record(
                &mut journal,
                &report,
                b"parameters",
                b"stdout",
                &[b"support"]
            )
            .unwrap(),
            Recorded::New
        );
        let n = journal.sequence().unwrap();
        assert_eq!(
            record(
                &mut journal,
                &report,
                b"parameters",
                b"stdout",
                &[b"support"]
            )
            .unwrap(),
            Recorded::Replay
        );
        assert_eq!(journal.sequence().unwrap(), n);
        drop(journal);
        let mut journal = TechnicalJournal::open(directory.0.join("store")).unwrap();
        assert_eq!(journal.result("ATT-1").unwrap(), Some(raw.clone()));
        let query = encode_message(&fixture("query")).unwrap();
        let answer = journal
            .answer(&query, "ANSWER-1", "2026-10-19T12:00:20Z")
            .unwrap();
        assert_eq!(answer.result, Some(raw));
        let n = journal.sequence().unwrap();
        drop(journal);
        let mut journal = TechnicalJournal::open(directory.0.join("store")).unwrap();
        let replay = journal
            .answer(&query, "IGNORED-ID", "2026-10-20T00:00:00Z")
            .unwrap();
        assert!(replay.replay);
        assert_eq!(replay.response, answer.response);
        assert_eq!(replay.result, answer.result);
        assert_eq!(journal.sequence().unwrap(), n);
    }

    #[test]
    fn bound_result_rejects_wrong_effective_bytes() {
        let (_directory, mut journal, report) = setup();
        let result = record(&mut journal, &report, b"other", b"stdout", &[b"support"]);
        rejected(result, &journal);
    }

    #[test]
    fn bound_result_rejects_wrong_or_duplicate_supports() {
        let (_directory, mut journal, report) = setup();
        for supports in [vec![b"other".as_slice()], vec![b"support".as_slice(); 2]] {
            let result = record(&mut journal, &report, b"parameters", b"stdout", &supports);
            rejected(result, &journal);
        }
    }

    #[test]
    fn bound_result_rejects_stream_mismatch_and_truncation() {
        let (_directory, mut journal, mut report) = setup();
        let result = record(
            &mut journal,
            &report,
            b"parameters",
            b"wrong",
            &[b"support"],
        );
        rejected(result, &journal);
        report["payload"]["outcome"]["stdout_truncated"] = json!(true);
        let result = record(
            &mut journal,
            &report,
            b"parameters",
            b"stdout",
            &[b"support"],
        );
        rejected(result, &journal);
    }

    #[test]
    fn bound_result_legacy_path_remains_compatible() {
        let (_directory, mut journal, mut report) = setup();
        report["payload"]["outcome"] = fixture("result_completed")["payload"]["outcome"].clone();
        let result = record(
            &mut journal,
            &report,
            b"parameters",
            b"stdout",
            &[b"support"],
        );
        rejected(result, &journal);
        let raw = encode_message(&report).unwrap();
        assert_eq!(journal.record_report(&raw).unwrap(), Recorded::New);
        assert_eq!(journal.result("ATT-1").unwrap(), Some(raw));
    }
}
