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
    validate_content_result(raw, effective, stdout, stderr, supports)?;
    journal
        .record_report(raw)
        .map_err(MaterialRecordError::Journal)
}

fn validate_content_result(
    raw: &[u8],
    effective: &[u8],
    stdout: &[u8],
    stderr: &[u8],
    supports: &[&[u8]],
) -> Result<(), MaterialRecordError> {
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
    Ok(())
}

/// Storage and journal failures; no failure grants operational authority.
#[derive(Debug)]
pub enum PersistedMaterialError {
    /// The existing content or journal contract rejected the result.
    Material(MaterialRecordError),
    /// A private directory or file could not be verified or synchronized.
    Storage(std::io::Error),
}

#[cfg(target_os = "linux")]
mod private_material {
    use super::{MAX_CONTENT_BYTES, content_reference};
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Read, Write},
        os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        path::{Component, Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    // Linux O_NOFOLLOW | O_NONBLOCK on the supported architectures.
    const SAFE_FLAGS: i32 = 0x20000 | 0x800;

    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "private material contract rejected",
        )
    }

    fn require(ok: bool) -> io::Result<()> {
        if ok { Ok(()) } else { Err(invalid()) }
    }

    fn identity(m: &fs::Metadata) -> (u64, u64) {
        (m.dev(), m.ino())
    }

    fn private(m: &fs::Metadata) -> bool {
        m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0
    }

    fn root_metadata(path: &Path) -> io::Result<fs::Metadata> {
        require(
            path.is_absolute()
                && path != Path::new("/")
                && !path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir)),
        )?;
        for p in path.ancestors() {
            require(!fs::symlink_metadata(p)?.file_type().is_symlink())?;
        }
        let m = fs::symlink_metadata(path)?;
        require(m.is_dir() && private(&m))?;
        Ok(m)
    }

    pub(super) struct Root {
        path: PathBuf,
        fd: File,
    }

    impl Root {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let before = root_metadata(path)?;
            let fd = OpenOptions::new()
                .read(true)
                .custom_flags(SAFE_FLAGS)
                .open(path)?;
            require(identity(&before) == identity(&fd.metadata()?))?;
            fd.try_lock()
                .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "material root locked"))?;
            let root = Self {
                path: path.into(),
                fd,
            };
            root.check()?;
            Ok(root)
        }

        pub(super) fn check(&self) -> io::Result<()> {
            let m = self.fd.metadata()?;
            require(
                m.is_dir() && private(&m) && identity(&m) == identity(&root_metadata(&self.path)?),
            )
        }

        pub(super) fn id(&self) -> io::Result<(u64, u64)> {
            Ok(identity(&self.fd.metadata()?))
        }

        fn anchored(&self, name: &str) -> PathBuf {
            PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd())).join(name)
        }

        fn filename(data: &[u8]) -> io::Result<String> {
            let reference = content_reference(data).ok_or_else(invalid)?;
            Ok(format!("{}.bin", &reference[7..]))
        }

        pub(super) fn verify(&self, data: &[u8]) -> io::Result<()> {
            self.check()?;
            let p = self.anchored(&Self::filename(data)?);
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(SAFE_FLAGS)
                .open(&p)?;
            let before = f.metadata()?;
            require(
                before.is_file()
                    && private(&before)
                    && before.nlink() == 1
                    && before.len() == data.len() as u64,
            )?;
            let mut observed = Vec::new();
            (&mut f)
                .take((MAX_CONTENT_BYTES + 1) as u64)
                .read_to_end(&mut observed)?;
            let after = f.metadata()?;
            let linked = fs::symlink_metadata(&p)?;
            let same = |m: &fs::Metadata| {
                identity(m) == identity(&before)
                    && m.len() == before.len()
                    && m.mode() == before.mode()
                    && m.uid() == before.uid()
                    && m.nlink() == 1
                    && m.mtime() == before.mtime()
                    && m.mtime_nsec() == before.mtime_nsec()
                    && m.ctime() == before.ctime()
                    && m.ctime_nsec() == before.ctime_nsec()
            };
            require(same(&after) && same(&linked) && observed == data)?;
            f.sync_all()?;
            self.check()?;
            Ok(())
        }

        pub(super) fn put(&self, data: &[u8]) -> io::Result<()> {
            self.check()?;
            let p = self.anchored(&Self::filename(data)?);
            match fs::symlink_metadata(&p) {
                Ok(_) => {
                    self.verify(data)?;
                    self.fd.sync_all()?;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
            // No cooperating writer can replace a name while the directory is locked.
            // Unreferenced temporary files after a crash are not evidence.
            let mut temp = None;
            for _ in 0..128 {
                let candidate = self.anchored(&format!(
                    ".ardrec-material-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(SAFE_FLAGS)
                    .open(&candidate)
                {
                    Ok(f) => {
                        temp = Some((candidate, f));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e),
                }
            }
            let (tmp, mut f) = temp.ok_or_else(invalid)?;
            let result = (|| {
                f.write_all(data)?;
                f.sync_all()?;
                self.check()?;
                // Hard-link installation is atomic and cannot replace an existing object.
                fs::hard_link(&tmp, &p)?;
                fs::remove_file(&tmp)?;
                self.fd.sync_all()?;
                self.verify(data)
            })();
            // A failure after installation is fail-closed; never delete the content name.
            if result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            result
        }
    }
}

/// Two existing private, distinct Linux material roots, locked for one writer.
/// Byte files use `<sha256>.bin`, compatible with Python R361 and AL-06-0023.
#[cfg(target_os = "linux")]
pub struct PrivateMaterialStore {
    supports: private_material::Root,
    parameters: private_material::Root,
}

#[cfg(target_os = "linux")]
impl PrivateMaterialStore {
    /// Open existing private roots; never create, chmod or replace a directory.
    pub fn open(
        support_root: &std::path::Path,
        parameter_root: &std::path::Path,
    ) -> std::io::Result<Self> {
        if support_root.starts_with(parameter_root) || parameter_root.starts_with(support_root) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "material roots overlap",
            ));
        }
        let supports = private_material::Root::open(support_root)?;
        let parameters = private_material::Root::open(parameter_root)?;
        if supports.id()? == parameters.id()? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "material roots overlap",
            ));
        }
        Ok(Self {
            supports,
            parameters,
        })
    }

    /// Retain a nonempty declared descriptor with its expected content identity.
    /// The caller must separately bind this reference to the frozen request/catalog.
    pub fn put_declared_parameters(&self, reference: &str, data: &[u8]) -> std::io::Result<()> {
        if data.is_empty() || content_reference(data).as_deref() != Some(reference) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "declared parameter reference mismatch",
            ));
        }
        self.parameters.put(data)
    }
}

/// Verify supplied content, persist and re-read bytes, then register the result.
/// Orphan objects are possible if the journal rejects or an interruption occurs.
/// No orphan establishes execution, and no physical observation is accredited.
#[cfg(target_os = "linux")]
pub fn record_persisted_result(
    store: &PrivateMaterialStore,
    journal: &mut crate::journal::TechnicalJournal,
    raw: &[u8],
    effective: &[u8],
    stdout: &[u8],
    stderr: &[u8],
    supports: &[&[u8]],
) -> Result<crate::journal::Recorded, PersistedMaterialError> {
    use PersistedMaterialError::{Material, Storage};
    validate_content_result(raw, effective, stdout, stderr, supports).map_err(Material)?;
    store.parameters.put(effective).map_err(Storage)?;
    for bytes in [stdout, stderr].into_iter().chain(supports.iter().copied()) {
        store.supports.put(bytes).map_err(Storage)?;
    }
    store.parameters.verify(effective).map_err(Storage)?;
    for bytes in [stdout, stderr].into_iter().chain(supports.iter().copied()) {
        store.supports.verify(bytes).map_err(Storage)?;
    }
    record_content_result(journal, raw, effective, stdout, stderr, supports).map_err(Material)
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

    #[cfg(target_os = "linux")]
    fn private_roots(d: &Directory) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::DirBuilderExt;
        let s = d.0.join("supports");
        let p = d.0.join("parameters");
        for root in [&s, &p] {
            fs::DirBuilder::new().mode(0o700).create(root).unwrap();
        }
        (s, p)
    }

    #[cfg(target_os = "linux")]
    fn object(root: &std::path::Path, data: &[u8]) -> PathBuf {
        root.join(format!("{}.bin", &content_reference(data).unwrap()[7..]))
    }

    #[cfg(target_os = "linux")]
    fn persist(
        store: &super::PrivateMaterialStore,
        journal: &mut TechnicalJournal,
        report: &Value,
        data: &[u8],
    ) -> Result<Recorded, super::PersistedMaterialError> {
        super::record_persisted_result(
            store,
            journal,
            &encode_message(report).unwrap(),
            data,
            b"stdout",
            b"",
            &[b"support"],
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_result_retains_and_recovers_bytes() {
        use std::os::unix::fs::MetadataExt;
        let (d, mut journal, report) = setup();
        let (s, p) = private_roots(&d);
        let store = super::PrivateMaterialStore::open(&s, &p).unwrap();
        store
            .put_declared_parameters(&content_reference(b"declared").unwrap(), b"declared")
            .unwrap();
        assert_eq!(
            persist(&store, &mut journal, &report, b"parameters").unwrap(),
            Recorded::New
        );
        for (root, bytes) in [
            (&p, b"declared".as_slice()),
            (&p, b"parameters".as_slice()),
            (&s, b"stdout".as_slice()),
            (&s, b"".as_slice()),
            (&s, b"support".as_slice()),
        ] {
            let file = object(root, bytes);
            assert_eq!(fs::read(&file).unwrap(), bytes);
            let m = fs::metadata(&file).unwrap();
            assert_eq!(m.mode() & 0o777, 0o600);
            assert_eq!(m.nlink(), 1);
        }
        let n = journal.sequence().unwrap();
        let leftover = s.join(".interrupted-link-fixture");
        fs::hard_link(object(&s, b"support"), &leftover).unwrap();
        assert!(persist(&store, &mut journal, &report, b"parameters").is_err());
        assert_eq!(journal.sequence().unwrap(), n);
        fs::remove_file(leftover).unwrap();
        drop(store);
        drop(journal);
        let store = super::PrivateMaterialStore::open(&s, &p).unwrap();
        let mut journal = TechnicalJournal::open(d.0.join("store")).unwrap();
        assert_eq!(
            persist(&store, &mut journal, &report, b"parameters").unwrap(),
            Recorded::Replay
        );
        assert_eq!(journal.sequence().unwrap(), n);
        assert_eq!(
            journal.result("ATT-1").unwrap(),
            Some(encode_message(&report).unwrap())
        );
        let answer = journal
            .answer(
                &encode_message(&fixture("query")).unwrap(),
                "ANSWER-1",
                "2026-10-19T12:00:20Z",
            )
            .unwrap();
        assert_eq!(answer.result, Some(encode_message(&report).unwrap()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_result_wrong_material_no_write() {
        let (d, mut journal, report) = setup();
        let (s, p) = private_roots(&d);
        let store = super::PrivateMaterialStore::open(&s, &p).unwrap();
        assert!(persist(&store, &mut journal, &report, b"wrong").is_err());
        assert!(
            store
                .put_declared_parameters(&content_reference(b"declared").unwrap(), b"wrong")
                .is_err()
        );
        assert_eq!(fs::read_dir(s).unwrap().count(), 0);
        assert_eq!(fs::read_dir(p).unwrap().count(), 0);
        assert_eq!(journal.sequence().unwrap(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_result_corrupt_object_blocks_journal() {
        use std::os::unix::fs::PermissionsExt;
        let (d, mut journal, report) = setup();
        let (s, p) = private_roots(&d);
        let target = object(&s, b"support");
        fs::write(&target, b"corrupt").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let store = super::PrivateMaterialStore::open(&s, &p).unwrap();
        assert!(persist(&store, &mut journal, &report, b"parameters").is_err());
        assert_eq!(fs::read(target).unwrap(), b"corrupt");
        assert_eq!(journal.sequence().unwrap(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_result_rejects_symlink_and_concurrent_root() {
        use std::os::unix::fs::symlink;
        let (d, mut journal, report) = setup();
        let (s, p) = private_roots(&d);
        let target = object(&s, b"support");
        symlink(d.0.join("missing"), &target).unwrap();
        let store = super::PrivateMaterialStore::open(&s, &p).unwrap();
        assert!(super::PrivateMaterialStore::open(&s, &p).is_err());
        assert!(persist(&store, &mut journal, &report, b"parameters").is_err());
        assert!(
            fs::symlink_metadata(target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(journal.sequence().unwrap(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_result_journal_rejection_leaves_uncredited_objects() {
        let (d, mut journal, mut report) = setup();
        let (s, p) = private_roots(&d);
        let store = super::PrivateMaterialStore::open(&s, &p).unwrap();
        report["record_id"] = json!("OTHER");
        assert!(persist(&store, &mut journal, &report, b"parameters").is_err());
        assert_eq!(journal.sequence().unwrap(), 1);
        assert!(journal.result("ATT-1").unwrap().is_none());
        assert_eq!(fs::read(object(&s, b"support")).unwrap(), b"support");
        report["record_id"] = json!("REG-1");
        assert_eq!(
            persist(&store, &mut journal, &report, b"parameters").unwrap(),
            Recorded::New
        );
    }
}
