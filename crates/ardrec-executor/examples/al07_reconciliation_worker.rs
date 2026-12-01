//! AL-07 mutual local reconciliation; never dispatches technical tools.
use ardrec_executor::{
    journal::TechnicalJournal,
    peer_identity::{PeerIdentity, authenticate_peer},
    reconciliation_transport::serve_query_checked,
};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use rustix::time::{ClockId, clock_gettime};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::Path,
    sync::mpsc,
    time::Duration,
};

fn check(ok: bool, code: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, code))
    }
}
fn hash(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
fn field<'a>(raw: &'a str, name: &str) -> io::Result<&'a str> {
    raw.lines()
        .find_map(|line| line.strip_prefix(name))
        .map(str::trim)
        .ok_or_else(|| io::Error::other("missing proc field"))
}
type FileIdentity = (u64, u64, u64, i64, i64, i64, i64, u32, u32);
fn identity(m: &fs::Metadata) -> FileIdentity {
    (
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode(),
        m.uid(),
    )
}
fn checked_hash(path: &Path, limit: u64, uid: u32, executable: bool) -> io::Result<String> {
    let mut file = File::open(path)?;
    let before = file.metadata()?;
    check(
        before.is_file()
            && before.size() > 0
            && before.size() <= limit
            && before.mode() & 0o022 == 0
            && (before.uid() == uid || (executable && before.uid() == 0)),
        "file policy",
    )?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        check(count <= limit, "file limit")?;
        hasher.update(&buffer[..n]);
    }
    check(
        count == before.size()
            && identity(&before) == identity(&file.metadata()?)
            && identity(&before) == identity(&fs::metadata(path)?),
        "file changed",
    )?;
    Ok(format!("{:x}", hasher.finalize()))
}
struct Parent {
    pid: i32,
    uid: u32,
    gid: u32,
    fd: OwnedFd,
    policy: Value,
    executable_fd: u32,
}
impl Parent {
    fn verify(&self, connection: &UnixStream, expected: PeerIdentity) -> io::Result<()> {
        authenticate_peer(connection, expected)?;
        let own = fs::read_to_string("/proc/self/status")?;
        check(
            field(&own, "PPid:")?.parse::<i32>().ok() == Some(self.pid),
            "parent changed",
        )?;
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", self.fd.as_raw_fd()))?;
        check(
            field(&info, "Pid:")?.parse::<i32>().ok() == Some(self.pid),
            "parent pidfd changed",
        )?;
        let root = std::path::PathBuf::from(format!("/proc/{}", self.pid));
        let statline = fs::read_to_string(root.join("stat"))?;
        let tail = statline
            .rsplit_once(')')
            .ok_or_else(|| io::Error::other("stat format"))?
            .1;
        let parts: Vec<_> = tail.split_whitespace().collect();
        check(
            parts.len() > 19 && !matches!(parts[0], "Z" | "X" | "x"),
            "parent dead",
        )?;
        let start: u64 = parts[19].parse().map_err(io::Error::other)?;
        let status = fs::read_to_string(root.join("status"))?;
        for (key, value) in [("Uid:", self.uid), ("Gid:", self.gid)] {
            let values: Vec<_> = field(&status, key)?.split_whitespace().collect();
            check(
                values.len() == 4 && values.iter().all(|s| s.parse::<u32>().ok() == Some(value)),
                "parent accounts",
            )?;
        }
        let mut namespaces = serde_json::Map::new();
        for ns in ["user", "pid", "mnt", "net", "ipc", "uts", "cgroup", "time"] {
            let val = match fs::read_link(Path::new("/proc/self/ns").join(ns)) {
                Ok(p) => Value::String(
                    p.to_str()
                        .ok_or_else(|| io::Error::other("namespace"))?
                        .to_owned(),
                ),
                Err(e)
                    if ns == "time"
                        && e.kind() == io::ErrorKind::NotFound
                        && !Path::new("/proc/self/ns/time").exists() =>
                {
                    Value::Null
                }
                Err(e) => return Err(e),
            };
            namespaces.insert(ns.to_owned(), val);
        }
        // The parent retains its listener and verifies its own live snapshot.
        // Inspect our inherited read-only executable descriptor, not restricted
        // /proc/<parent>/exe or /proc/<parent>/fd (Yama remains enabled).
        let executable = checked_hash(
            Path::new(&format!("/proc/self/fd/{}", self.executable_fd)),
            128 * 1024 * 1024,
            self.uid,
            true,
        )?;
        let actual = json!({"pid":self.pid,"uid":self.uid,"gid":self.gid,"start_ticks":start,
            "namespaces":namespaces,"executable_sha256":executable,"remote_fd":self.policy["remote_fd"],
            "remote_socket":self.policy["remote_socket"]});
        check(actual == self.policy, "parent policy mismatch")?;
        let own = fs::read_to_string("/proc/self/status")?;
        check(
            field(&own, "PPid:")?.parse::<i32>().ok() == Some(self.pid),
            "parent gone",
        )
    }
}
// Ordered reads delimit uncertainty without pretending that clocks are atomic.
fn clock_ns(id: ClockId) -> io::Result<u64> {
    let t = clock_gettime(id);
    u64::try_from(i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec))
        .map_err(io::Error::other)
}
fn clock_sample() -> io::Result<[u64; 4]> {
    Ok([
        clock_ns(ClockId::Monotonic)?,
        clock_ns(ClockId::Boottime)?,
        clock_ns(ClockId::Realtime)?,
        clock_ns(ClockId::Monotonic)?,
    ])
}
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 14 {
        return Err("expected strict supervisor policy and query/HEAD pins".into());
    }
    let pid: i32 = args[3].parse()?;
    let uid: u32 = args[4].parse()?;
    let gid: u32 = args[5].parse()?;
    let expected = PeerIdentity::new(pid.try_into()?, uid, gid)?;
    let timeout = Duration::from_millis(args[8].parse()?);
    check(
        !timeout.is_zero() && timeout <= Duration::from_secs(20),
        "invalid timeout",
    )?;
    check(
        args[9].len() <= 4096 && hash(args[9].as_bytes()) == args[10],
        "parent policy pin",
    )?;
    for p in [&args[11], &args[12]] {
        check(
            p.len() == 64
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid pin",
        )?;
    }
    let policy: Value = serde_json::from_str(&args[9])?;
    let fd = pidfd_open(
        Pid::from_raw(pid).ok_or("invalid parent PID")?,
        PidfdFlags::empty(),
    )?;
    let executable_fd: u32 = args[13].parse()?;
    check(
        (3..i32::MAX as u32).contains(&executable_fd),
        "parent executable fd",
    )?;
    let parent = Parent {
        pid,
        uid,
        gid,
        fd,
        policy,
        executable_fd,
    };
    let connection = UnixStream::connect(&args[2])?;
    parent.verify(&connection, expected)?;
    let head = Path::new(&args[1]).join("HEAD");
    let verify_head = || -> io::Result<()> {
        check(
            !fs::symlink_metadata(&head)?.file_type().is_symlink()
                && checked_hash(&head, 256, uid, false)? == args[12],
            "technical HEAD mismatch",
        )
    };
    verify_head()?;
    let mut journal = TechnicalJournal::open(&args[1])?;
    verify_head()?;
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let mut timing_start = None;
    let mut timing_end = None;
    println!("READY {}", connection.as_raw_fd());
    io::stdout().flush()?;
    serve_query_checked(
        &mut journal,
        connection.try_clone()?,
        &args[6],
        &args[7],
        timeout,
        expected,
        |stream, raw| {
            // The transport calls this with None after journal.answer returns.
            if raw.is_none() && timing_start.is_some() {
                timing_end = Some(clock_sample()?);
            }
            parent.verify(stream, expected)?;
            if let Some(raw) = raw {
                check(hash(raw) == args[11], "query pin mismatch")?;
                verify_head()?;
                // Last action before the transport enters journal.answer.
                timing_start = Some(clock_sample()?);
            }
            Ok(())
        },
    )?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let _reader = std::thread::spawn(move || {
        let mut byte = [0_u8; 1];
        let result = io::stdin().read_exact(&mut byte).map(|()| byte[0]);
        let _ = sender.send(result);
    });
    if receiver.recv_timeout(Duration::from_secs(25))?? != b'K' {
        return Err("invalid local completion acknowledgement".into());
    }
    let receipt = json!({"schema":"ardrec-al04-reconciliation-clock-1",
        "scope":"RUST_DURABLE_ANSWER_ONLY", "pid":std::process::id(),
        "boot_id":boot_id.trim(), "query_sha256":args[11],
        "start":timing_start.ok_or("clock start missing")?,
        "end":timing_end.ok_or("clock end missing")?});
    println!("{receipt}");
    io::stdout().flush()?;
    drop(connection);
    Ok(())
}
