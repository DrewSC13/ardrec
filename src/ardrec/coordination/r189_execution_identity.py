"""R189-F2: observación local DEV; never an authorization or independent attestation."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid

from ardrec.coordination import r189_single_operator_profile as f1

SCHEMA = "ARDREC-R189-F2-EXECUTION-IDENTITY-v1"
ROOT = Path(__file__).resolve().parents[3]
MAX_BYTES = 2 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
NAME = re.compile(r"receipt-[0-9a-f]{32}\.json\Z")
LIMITS = {"authorization_verified": False, "independent_attestation": False,
          "physical_evidence_admitted": False, "network_traffic_authorized": False,
          "a6": "ND", "a9": "NOT_PUBLISHED", "confirmed_rf": None,
          "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO"}
ND = {"quarantine": "ND_NOT_OBSERVED_BY_THIS_PROCESS",
      "privileged_installation": "ND_NOT_OBSERVED_BY_THIS_PROCESS",
      "rust_executor": "ND_NOT_EXECUTED_OR_MEASURED",
      "loaded_memory": "ND_FILE_HASHES_ARE_NOT_MEMORY_ATTESTATION",
      "human_identity": "ND_OPERATOR_ID_IS_DECLARED_NOT_AUTHENTICATED"}


class Stop(ValueError):
    """Stable refusal; no secret-bearing exception detail on CLI."""


def need(condition, code):
    if not condition:
        raise Stop(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(*args):
    result = subprocess.run(("/usr/bin/git", "-c", "core.fsmonitor=false", *args), cwd=ROOT,
                            stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=30, check=False,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                                 "GIT_OPTIONAL_LOCKS": "0"})
    need(result.returncode == 0, "GIT_READ_FAILED")
    return result.stdout


def file_hash(path):
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode), "ARTIFACT_NOT_REGULAR")
        value = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
    need((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "ARTIFACT_CHANGED")
    return value


def source():
    need(Path.cwd().resolve() == ROOT, "REPOSITORY_ROOT_REQUIRED")
    need(Path(os.fsdecode(git("rev-parse", "--show-toplevel").strip())).resolve() == ROOT,
         "SOURCE_ROOT_MISMATCH")
    head = git("rev-parse", "HEAD").decode("ascii").strip()
    tree = git("rev-parse", "HEAD^{tree}").decode("ascii").strip()
    need(f1.HEAD_RE.fullmatch(head) and f1.TREE_RE.fullmatch(tree), "SOURCE_ID_INVALID")
    need(not git("status", "--porcelain=v1", "--untracked-files=all"), "SOURCE_DIRTY")
    entries = {}
    raw = git("ls-tree", "-r", "-z", "HEAD", "src/ardrec", "pyproject.toml", "uv.lock")
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, name = record.split(b"\t", 1)
        mode, kind, blob = metadata.decode("ascii").split()
        rel = name.decode("utf-8", "strict")
        path = ROOT / rel
        need(kind == "blob" and mode in ("100644", "100755") and
             path.resolve() == path and path.is_file(), "SOURCE_ARTIFACT_INVALID")
        data = path.read_bytes()
        git_blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data,
                                usedforsecurity=False).hexdigest()
        need(git_blob == blob, "SOURCE_ARTIFACT_CHANGED")
        entries[rel] = digest(data)
    required = {"src/ardrec/__main__.py", "src/ardrec/__init__.py",
                "src/ardrec/coordination/r189_single_operator_profile.py",
                "src/ardrec/coordination/r189_execution_identity.py", "pyproject.toml", "uv.lock"}
    need(required <= entries.keys(), "SOURCE_ARTIFACT_MISSING")
    for name, module in tuple(sys.modules.items()):
        if name != "ardrec" and not name.startswith("ardrec.") and name != "__main__":
            continue
        filename = getattr(module, "__file__", None)
        if name == "__main__":
            need(filename is not None and Path(filename).resolve() ==
                 ROOT / "src/ardrec/__main__.py", "CLI_ENTRY_MISMATCH")
        elif filename is None:
            paths = list(getattr(module, "__path__", ()))
            need(bool(paths) and all(Path(x).resolve().is_relative_to(ROOT / "src/ardrec") and
                 any(k.startswith(Path(x).resolve().relative_to(ROOT).as_posix() + "/") for k in entries)
                 for x in paths), "LOADED_MODULE_SOURCE_ND")
            continue
        path = Path(filename).resolve()
        need(path.is_relative_to(ROOT) and path.relative_to(ROOT).as_posix() in entries,
             "LOADED_MODULE_SOURCE_MISMATCH")
    need(git("rev-parse", "HEAD").decode("ascii").strip() == head and
         git("rev-parse", "HEAD^{tree}").decode("ascii").strip() == tree and
         not git("status", "--porcelain=v1", "--untracked-files=all"), "SOURCE_CHANGED_DURING_READ")
    return {"kind": "CHECKOUT", "head": head, "tree": tree,
            "files_sha256": entries, "manifest_sha256": digest(f1.canonical(entries))}


def observe(operator_id):
    uid = list(os.getresuid())
    gid = list(os.getresgid())
    need(uid[0] > 0 and len(set(uid)) == 1 and len(set(gid)) == 1, "NONROOT_UNIFORM_ID_REQUIRED")
    start = time.monotonic_ns()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    need(BOOT.fullmatch(boot), "BOOT_ID_INVALID")
    proc = Path("/proc/self/stat").read_text(encoding="ascii")
    ticks = int(proc.rsplit(")", 1)[1].split()[19])
    src = source()
    runtime = {"python_exe_sha256": file_hash(Path("/proc/self/exe")),
               "python_exe": os.readlink("/proc/self/exe"),
               "python_version": sys.version, "implementation": sys.implementation.name,
               "prefix": sys.prefix, "base_prefix": sys.base_prefix,
               "source_manifest_sha256": src["manifest_sha256"]}
    declared = f1.build_profile(head=src["head"], tree=src["tree"],
                                operator_uid=uid[1], operator_id=operator_id)
    need(Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip() == boot,
         "BOOT_CHANGED_DURING_READ")
    return {"schema": SCHEMA, "mode": "DEV_LOCAL_OBSERVATION", "receipt_id": uuid.uuid4().hex,
            "observed_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "monotonic_start_ns": start, "monotonic_end_ns": time.monotonic_ns(),
            "identity": {"uid": uid, "gid": gid, "operator_id": operator_id,
                         "pid": os.getpid(), "start_ticks": ticks, "boot_id": boot,
                         "host": os.uname().nodename, "kernel": os.uname().release},
            "source": src, "runtime": runtime,
            "runtime_sha256": digest(f1.canonical(runtime)), "f1_profile": declared,
            "f1_profile_sha256": digest(f1.canonical(declared)), "nd": dict(ND),
            "limits": dict(LIMITS)}


def parse(raw):
    need(0 < len(raw) <= MAX_BYTES, "RECEIPT_SIZE_INVALID")
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    obj = json.loads(raw.decode("ascii"), object_pairs_hook=pairs)
    need(type(obj) is dict and f1.canonical(obj) == raw, "RECEIPT_NOT_CANONICAL")
    return obj


def validate(raw, expected_sha, operator_id, uid, filename):
    need(HEX.fullmatch(expected_sha) and digest(raw) == expected_sha, "RECEIPT_DIGEST_MISMATCH")
    doc = parse(raw)
    need(set(doc) == {"schema", "mode", "receipt_id", "observed_at", "monotonic_start_ns",
                      "monotonic_end_ns", "identity", "source", "runtime", "runtime_sha256",
                      "f1_profile", "f1_profile_sha256", "nd", "limits"}, "RECEIPT_FIELDS_INVALID")
    need(doc["schema"] == SCHEMA and doc["mode"] == "DEV_LOCAL_OBSERVATION" and
         filename == "receipt-" + doc["receipt_id"] + ".json" and NAME.fullmatch(filename), "RECEIPT_ID_INVALID")
    need(f1.canonical(doc["limits"]) == f1.canonical(LIMITS) and doc["nd"] == ND, "RECEIPT_SCOPE_INVALID")
    identity, src, runtime = doc["identity"], doc["source"], doc["runtime"]
    need(set(identity) == {"uid", "gid", "operator_id", "pid", "start_ticks", "boot_id", "host", "kernel"}, "IDENTITY_FIELDS_INVALID")
    need(type(uid) is int and uid > 0 and f1.canonical(identity["uid"]) == f1.canonical([uid]*3) and
         identity["operator_id"] == operator_id, "OPERATOR_MISMATCH")
    need(type(identity["gid"]) is list and len(identity["gid"]) == 3 and
         all(type(x) is int and x >= 0 for x in identity["gid"]) and len(set(identity["gid"])) == 1 and
         type(identity["pid"]) is int and identity["pid"] > 0 and
         type(identity["start_ticks"]) is int and identity["start_ticks"] >= 0 and
         BOOT.fullmatch(identity["boot_id"]) and all(type(identity[x]) is str and identity[x] for x in ("host", "kernel")), "IDENTITY_INVALID")
    need(set(src) == {"kind", "head", "tree", "files_sha256", "manifest_sha256"} and src["kind"] == "CHECKOUT" and
         type(src["files_sha256"]) is dict and bool(src["files_sha256"]) and
         all(type(k) is str and type(v) is str and HEX.fullmatch(v) for k,v in src["files_sha256"].items()) and
         digest(f1.canonical(src["files_sha256"])) == src["manifest_sha256"], "SOURCE_MANIFEST_INVALID")
    need(set(runtime) == {"python_exe_sha256", "python_exe", "python_version", "implementation", "prefix", "base_prefix", "source_manifest_sha256"} and
         all(type(x) is str and x for x in runtime.values()) and HEX.fullmatch(runtime["python_exe_sha256"]) and
         runtime["source_manifest_sha256"] == src["manifest_sha256"] and
         digest(f1.canonical(runtime)) == doc["runtime_sha256"], "RUNTIME_DIGEST_MISMATCH")
    checked = f1.verify_profile(f1.canonical(doc["f1_profile"]), head=src["head"], tree=src["tree"],
                                operator_uid=uid, operator_id=operator_id)
    need(checked["profile_sha256"] == doc["f1_profile_sha256"], "F1_DIGEST_MISMATCH")
    stamp = datetime.fromisoformat(doc["observed_at"])
    need(stamp.tzinfo == timezone.utc and stamp.isoformat(timespec="microseconds") == doc["observed_at"], "UTC_INVALID")
    a,b = doc["monotonic_start_ns"], doc["monotonic_end_ns"]
    need(type(a) is int and type(b) is int and 0 <= a <= b, "MONOTONIC_INVALID")
    return doc


def compare_current(doc, current, max_age):
    need(type(max_age) is int and max_age > 0, "FRESHNESS_LIMIT_REQUIRED")
    a,b = doc["identity"], current["identity"]
    for key in ("uid", "gid", "operator_id", "host", "kernel", "boot_id"):
        need(a[key] == b[key], "CURRENT_IDENTITY_MISMATCH_" + key.upper())
    need(doc["source"] == current["source"], "CURRENT_SOURCE_MISMATCH")
    need(doc["runtime_sha256"] == current["runtime_sha256"], "CURRENT_RUNTIME_MISMATCH")
    age = current["monotonic_start_ns"] - doc["monotonic_end_ns"]
    utc_age = (datetime.fromisoformat(current["observed_at"]) - datetime.fromisoformat(doc["observed_at"])).total_seconds()
    need(0 <= age <= max_age*1_000_000_000 and 0 <= utc_age <= max_age, "RECEIPT_STALE_OR_CLOCK_CHANGED")


def private_fd(create=False):
    need(os.geteuid() > 0 and Path.cwd().resolve() == ROOT, "NONROOT_REPOSITORY_REQUIRED")
    rel = "runtime/r189-f2"
    need(not git("ls-files", "--", rel), "PRIVATE_PATH_TRACKED")
    git("check-ignore", "--no-index", rel + "/receipt-check.json")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(ROOT, flags)
    try:
        for name in ("runtime", "r189-f2"):
            if create:
                try:
                    os.mkdir(name, mode=0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            need(st.st_uid == os.geteuid() and not (st.st_mode & 0o022) and
                 (name != "r189-f2" or stat.S_IMODE(st.st_mode) == 0o700), "PRIVATE_DIR_UNTRUSTED")
        return fd
    except BaseException:
        os.close(fd)
        raise


def publish(fd, name, raw):
    need(NAME.fullmatch(name) and 0 < len(raw) <= MAX_BYTES, "RECEIPT_WRITE_INVALID")
    temp = ".pending-" + uuid.uuid4().hex
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(temp, flags, 0o600, dir_fd=fd), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    # Exclusive publication; incomplete originals are retained, never overwritten.
    os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    os.fsync(fd)
    os.unlink(temp, dir_fd=fd)
    os.fsync(fd)


def private_link_count(fd, st):
    if st.st_nlink == 1:
        return True
    if st.st_nlink != 2:
        return False
    # Recover read-only after interruption between link and temporary unlink.
    matches = 0
    for item in os.listdir(fd):
        if re.fullmatch(r"\.pending-[0-9a-f]{32}", item):
            other = os.stat(item, dir_fd=fd, follow_symlinks=False)
            if (other.st_dev, other.st_ino) == (st.st_dev, st.st_ino):
                matches += 1
    return matches == 1


def reopen(fd, name):
    need(NAME.fullmatch(name), "RECEIPT_NAME_INVALID")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
             stat.S_IMODE(st.st_mode) == 0o600 and private_link_count(fd, st) and
             0 < st.st_size <= MAX_BYTES, "RECEIPT_FILE_UNTRUSTED")
        raw = stream.read(MAX_BYTES+1)
        after = os.fstat(stream.fileno())
        need(len(raw) == st.st_size and (st.st_size,st.st_mtime_ns,st.st_ctime_ns) ==
             (after.st_size,after.st_mtime_ns,after.st_ctime_ns), "RECEIPT_CHANGED_DURING_READ")
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description="R189-F2 / identidad local DEV, sin autoridad")
    sub = parser.add_subparsers(dest="action", required=True)
    capture = sub.add_parser("capturar")
    capture.add_argument("--operator-id", required=True)
    for action in ("reabrir", "verificar"):
        p = sub.add_parser(action)
        p.add_argument("--operator-id", required=True)
        p.add_argument("--recibo", required=True)
        p.add_argument("--sha256", required=True)
        if action == "reabrir":
            p.add_argument("--detalle", action="store_true")
        if action == "verificar":
            p.add_argument("--max-age-seconds", required=True, type=int)
    args = parser.parse_args(argv)
    fd = None
    try:
        if args.action == "capturar":
            doc = observe(args.operator_id)
            name = "receipt-" + doc["receipt_id"] + ".json"
            raw = f1.canonical(doc)
            sha = digest(raw)
            validate(raw, sha, args.operator_id, os.geteuid(), name)
            fd = private_fd(create=True)
            publish(fd, name, raw)
            need(reopen(fd, name) == raw, "PUBLISHED_BYTES_MISMATCH")
            status = "CAPTURED_LOCAL_DEV"
        else:
            name, sha = args.recibo, args.sha256
            fd = private_fd()
            doc = validate(reopen(fd, name), sha, args.operator_id, os.geteuid(), name)
            status = "HISTORICAL_INTEGRITY_ONLY"
            if args.action == "verificar":
                compare_current(doc, observe(args.operator_id), args.max_age_seconds)
                status = "CURRENT_LOCAL_MATCH"
        result = {"status": status, "receipt": name, "sha256": sha,
                  "artifact_root": str(ROOT / "runtime/r189-f2"),
                  "observed_at": doc["observed_at"], "head": doc["source"]["head"],
                  "tree": doc["source"]["tree"], "runtime_sha256": doc["runtime_sha256"],
                  "source_file_count": len(doc["source"]["files_sha256"]),
                  "nd": doc["nd"], **LIMITS}
        if args.action == "reabrir" and args.detalle:
            result["historical_receipt"] = doc
        sys.stdout.buffer.write(f1.canonical(result))
        return 0
    except (Stop, f1.ProfileError, OSError, ValueError, TypeError, KeyError, AttributeError,
            OverflowError, RecursionError, subprocess.SubprocessError) as exc:
        code = str(exc) if isinstance(exc, Stop) else type(exc).__name__
        print("R189_F2_STOP=" + code, file=sys.stderr)
        print("P8=NO-GO", file=sys.stderr)
        return 2
    finally:
        if fd is not None:
            os.close(fd)
