#!/usr/bin/env python3
"""ARDREC R189-F4 external root agent: signed, one-shot B4/B9 source staging.

The agent is installed outside the checkout. It validates F2/F3 directly,
re-reads the operator-owned revocation history before each phase, writes a
root-owned hash-chained journal, and publishes source candidates only.
It does not execute B4/B9, open network connections, start VMs, or claim
physical restoration. P7 remains draft and P8 remains NO-GO.
"""
from __future__ import annotations

from datetime import datetime, timezone
import argparse
import fcntl
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import stat
import sys
import time
import uuid

INSTALL_ROOT = Path("/opt/ardrec/r189-f4-agent-v2")
SELF = INSTALL_ROOT / "installer.py"
RUNTIME = INSTALL_ROOT / "runtime"
MANIFEST = INSTALL_ROOT / "manifest.json"
DEFAULT_AUTHORITY = Path("/home/cicada/ardrec-lab/r189-f3-v2/authority")
PARENT = Path("/var/lib/ardrec")
STATE = PARENT / "r189-f4-stage-state-v2"
CANDIDATE_NAMES = {"b4": "r189-b4-source-candidate-v2",
                   "b9": "r189-b9-source-candidate-v2"}
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
REV_NAME = re.compile(r"revocation-([0-9]{6})\.json\Z")
MAX_WINDOW_NS = 60_000_000_000


class Refusal(ValueError):
    pass


def need(ok: bool, code: str) -> None:
    if not ok:
        raise Refusal(code)

def _read_loginuid() -> int:
    try:
        raw = Path("/proc/self/loginuid").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise Refusal("SUDO_LOGINUID_UNAVAILABLE") from exc
    need(re.fullmatch(r"[0-9]{1,10}", raw) is not None,
         "SUDO_LOGINUID_INVALID")
    return int(raw)


def _sudo_operator_identity() -> tuple[int, int, str]:
    need(os.geteuid() == 0, "SUDO_ROOT_REQUIRED")
    raw_uid = os.environ.get("SUDO_UID", "")
    raw_gid = os.environ.get("SUDO_GID", "")
    sudo_user = os.environ.get("SUDO_USER", "")
    need(re.fullmatch(r"[1-9][0-9]{0,9}", raw_uid) is not None,
         "SUDO_OPERATOR_UID_INVALID")
    need(re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", raw_gid) is not None,
         "SUDO_OPERATOR_GID_INVALID")
    need(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", sudo_user) is not None,
         "SUDO_OPERATOR_NAME_INVALID")
    uid, gid = int(raw_uid), int(raw_gid)
    need(_read_loginuid() == uid, "SUDO_LOGINUID_MISMATCH")
    try:
        account = pwd.getpwuid(uid)
    except (KeyError, OverflowError) as exc:
        raise Refusal("SUDO_OPERATOR_ACCOUNT_UNKNOWN") from exc
    need(account.pw_uid == uid and account.pw_name == sudo_user and
         account.pw_gid == gid, "SUDO_OPERATOR_ACCOUNT_MISMATCH")
    return uid, gid, sudo_user


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _secure_directory(path: Path, *, owner: int, mode: int | None = None) -> None:
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
         st.st_uid == owner and not (stat.S_IMODE(st.st_mode) & 0o022),
         "DIRECTORY_METADATA_INVALID:" + str(path))
    if mode is not None:
        need(stat.S_IMODE(st.st_mode) == mode,
             "DIRECTORY_MODE_INVALID:" + str(path))


def _secure_file(path: Path, *, owner: int, limit: int = 2_000_000,
                 mode: int = 0o600) -> bytes:
    need(path.is_absolute() and not path.is_symlink(), "FILE_PATH_INVALID")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == owner and
         before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode and
         0 < before.st_size <= limit, "FILE_METADATA_INVALID:" + path.name)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        need((opened.st_dev, opened.st_ino, opened.st_size, opened.st_uid,
              opened.st_nlink) == (before.st_dev, before.st_ino, before.st_size,
                                  before.st_uid, before.st_nlink), "FILE_RACE")
        data = bytearray()
        while len(data) < opened.st_size:
            chunk = os.read(fd, min(65536, opened.st_size - len(data)))
            need(bool(chunk), "FILE_SHORT_READ")
            data.extend(chunk)
        after = os.fstat(fd)
        need((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns,
              opened.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size,
                                     after.st_mtime_ns, after.st_ctime_ns),
             "FILE_CHANGED_DURING_READ")
        return bytes(data)
    finally:
        os.close(fd)


def _read_operator_file(path: Path, *, owner: int, limit: int) -> bytes:
    # The operator's private home path may contain root-owned ancestors, but no
    # component may be a symlink or group/other writable.
    need(path.is_absolute(), "AUTHORITY_PATH_NOT_ABSOLUTE")
    for parent in reversed(path.parents):
        st = parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
             not (stat.S_IMODE(st.st_mode) & 0o022), "AUTHORITY_PARENT_UNSAFE")
    return _secure_file(path, owner=owner, limit=limit, mode=0o600)


def _root_file(relative: str, limit: int = 1_000_000) -> bytes:
    path = INSTALL_ROOT / relative
    for parent in reversed(path.parents):
        _secure_directory(parent, owner=0)
    return _secure_file(path, owner=0, limit=limit, mode=0o600)


def _preverify_installed_runtime():
    # Verify every executable byte before importing any installed module.
    raw_manifest = _secure_file(MANIFEST, owner=0, limit=200_000, mode=0o600)
    try:
        doc = json.loads(raw_manifest.decode("ascii"), object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, TypeError) as exc:
        raise Refusal("INSTALLED_MANIFEST_INVALID") from exc
    canonical = (json.dumps(doc, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    expected_files = {
        "installer.py", "runtime/ardrec/__init__.py",
        "runtime/ardrec/coordination/__init__.py",
        "runtime/ardrec/coordination/r146_independent_install.py",
        "runtime/ardrec/coordination/r163_single_operator_install_policy.py",
        "runtime/ardrec/coordination/r189_single_operator_profile.py",
        "runtime/ardrec/coordination/r189_execution_identity.py",
        "runtime/ardrec/coordination/r189_single_operator_authority.py",
        "runtime/ardrec/coordination/r189_f4_journal.py",
        "runtime/ardrec/coordination/r189_f4_bundle.py",
        "source/B4/source.py", "source/B9/source.py",
    }
    need(canonical == raw_manifest and set(doc) == {
        "schema", "approved_head", "approved_tree", "operator_uid", "operator_id",
        "files", "inventory_sha256", "custody_mode", "independent_authority",
        "operational_activation", "root_install_authorized", "candidate_only",
        "network_traffic_authorized", "p8"}, "INSTALLED_MANIFEST_SCHEMA_INVALID")
    need(type(doc["approved_head"]) is str and
         re.fullmatch(r"[0-9a-f]{40}", doc["approved_head"]) and
         type(doc["approved_tree"]) is str and
         re.fullmatch(r"[0-9a-f]{40}", doc["approved_tree"]) and
         type(doc["operator_uid"]) is int and doc["operator_uid"] > 0 and
         type(doc["operator_id"]) is str and
         re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", doc["operator_id"]) and
         type(doc["files"]) is dict and
         doc["schema"] == "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v2" and
         set(doc["files"]) == expected_files and
         doc["custody_mode"] == "SINGLE_HUMAN_OPERATOR" and
         doc["independent_authority"] is False and
         doc["operational_activation"] is False and
         doc["root_install_authorized"] is False and
         doc["candidate_only"] is True and
         doc["network_traffic_authorized"] is False and doc["p8"] == "NO-GO",
         "INSTALLED_MANIFEST_SCOPE_INVALID")
    for relative, expected_sha in doc["files"].items():
        need(type(expected_sha) is str and HEX64.fullmatch(expected_sha),
             "INSTALLED_FILE_HASH_FORMAT_INVALID")
        actual = _root_file(relative, 1_000_000)
        need(digest(actual) == expected_sha, "INSTALLED_FILE_HASH_MISMATCH:" + relative)
    b4_sha = digest(_root_file("source/B4/source.py"))
    b9_sha = digest(_root_file("source/B9/source.py"))
    need(b4_sha == "f64ce5f8c31cd80f98d07f47eb99728e15e406a66b697044e3d5eefd6a3f73e8" and
         b9_sha == "c3c840f66476f3f0bbd87e48f657fdc6270e09b57b130eaf9c5b3cb68980cbd3",
         "INSTALLED_SOURCE_PIN_INVALID")
    inventory = (json.dumps({"B4/source.py": b4_sha, "B9/source.py": b9_sha},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    need(digest(inventory) == doc["inventory_sha256"], "INSTALLED_INVENTORY_INVALID")
    return raw_manifest, doc


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "INSTALLED_MANIFEST_DUPLICATE_KEY")
        result[key] = value
    return result


def _root_entry():
    need(os.geteuid() == 0, "ROOT_REQUIRED")
    need(sys.flags.isolated == 1 and sys.dont_write_bytecode,
         "ISOLATED_PYTHON_REQUIRED")
    need(Path(sys.executable).resolve() == Path("/usr/bin/python3.14") and
         Path("/proc/self/exe").resolve() == Path("/usr/bin/python3.14"),
         "ROOT_INTERPRETER_PATH_MISMATCH")
    need(Path(__file__).absolute() == SELF and not Path(__file__).is_symlink(),
         "CHECKOUT_OR_UNEXPECTED_AGENT_FORBIDDEN")
    _secure_directory(Path("/opt"), owner=0)
    _secure_directory(Path("/opt/ardrec"), owner=0)
    _secure_directory(INSTALL_ROOT, owner=0, mode=0o700)
    _secure_directory(RUNTIME, owner=0, mode=0o700)
    _secure_directory(RUNTIME / "ardrec", owner=0, mode=0o700)
    _secure_directory(RUNTIME / "ardrec/coordination", owner=0, mode=0o700)
    _preverify_installed_runtime()


def _load_runtime():
    sys.path.insert(0, str(RUNTIME))
    from ardrec.coordination import r146_independent_install as engine
    from ardrec.coordination import r189_f4_bundle as bundle
    from ardrec.coordination import r189_f4_journal as journal
    from ardrec.coordination import r189_execution_identity as f2
    from ardrec.coordination import r189_single_operator_authority as f3
    return engine, bundle, journal, f2, f3


def _load_installed_bundle(bundle):
    manifest_raw = _root_file("manifest.json", 200_000)
    doc = bundle.parse(manifest_raw)
    files = {name: _root_file(name, 1_000_000)
             for name in bundle.FILES}
    bundle.verify_manifest(manifest_raw, files)
    need(digest(manifest_raw) == digest(_root_file("manifest.json", 200_000)),
         "INSTALLED_MANIFEST_CHANGED")
    return manifest_raw, doc, files


def _read_authority(authority_dir: Path, *, engine, bundle, f2, f3):
    operator_uid, operator_gid, operator_name = _sudo_operator_identity()
    need(tuple(CANDIDATE_NAMES.values()) == f3.STAGE_DESTINATIONS,
         "SIGNED_DESTINATION_CONTRACT_MISMATCH")
    need(authority_dir.is_absolute() and not authority_dir.is_symlink(),
         "AUTHORITY_DIRECTORY_INVALID")
    st = authority_dir.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == operator_uid and
         stat.S_IMODE(st.st_mode) == 0o700, "AUTHORITY_DIRECTORY_METADATA_INVALID")
    meta_raw = _read_operator_file(authority_dir / "store.json", owner=operator_uid, limit=8192)
    meta = f3.parse(meta_raw, 8192)
    need(meta.get("operator_id") == operator_name,
         "F3_OPERATOR_NAME_MISMATCH")
    need(set(meta) == {"schema", "operator_id", "operator_uid", "created_at"} and
         meta["schema"] == f3.STORE_SCHEMA and meta["operator_uid"] == operator_uid,
         "AUTHORITY_STORE_IDENTITY_INVALID")
    operator_id = meta["operator_id"]
    trust_raw = _read_operator_file(authority_dir / "trust.json", owner=operator_uid, limit=8192)
    auth_raw = _read_operator_file(authority_dir / "authorization.json", owner=operator_uid, limit=32768)
    f2_raw = _read_operator_file(authority_dir / "f2-receipt.json", owner=operator_uid, limit=f2.MAX_BYTES)
    bundle_raw = _read_operator_file(authority_dir / "bundle-manifest.json", owner=operator_uid, limit=200_000)
    names_before = sorted(p.name for p in authority_dir.iterdir()
                          if REV_NAME.fullmatch(p.name))
    need(bool(names_before), "AUTHORITY_REVOCATION_MISSING")
    need(names_before == [f"revocation-{i:06d}.json" for i in range(1, len(names_before) + 1)],
         "AUTHORITY_REVOCATION_SEQUENCE_GAP")
    history = [_read_operator_file(authority_dir / name, owner=operator_uid, limit=32768)
               for name in names_before]
    names_after = sorted(p.name for p in authority_dir.iterdir()
                         if REV_NAME.fullmatch(p.name))
    need(names_before == names_after, "AUTHORITY_CHANGED_DURING_READ")
    allowed = {"store.json", "authorization-private.pem", "revocation-private.pem",
               "trust.json", "r163-trust.json", "authorization.json",
               "r163-authorization.json", "f2-receipt.json", "bundle-manifest.json",
               *names_before}
    allowed.update(p.name for p in authority_dir.iterdir()
                   if re.fullmatch(r"r163-revocation-[0-9]{6}\.json", p.name))
    need({p.name for p in authority_dir.iterdir()} == allowed,
         "AUTHORITY_STORE_SCOPE_DRIFT")
    # Private keys are not opened or copied by the root agent. Their metadata
    # is checked only to detect an unexpected store shape.
    for key_name in ("authorization-private.pem", "revocation-private.pem"):
        key_path = authority_dir / key_name
        key_st = key_path.lstat()
        need(stat.S_ISREG(key_st.st_mode) and key_st.st_uid == operator_uid and
             key_st.st_nlink == 1 and stat.S_IMODE(key_st.st_mode) == 0o600,
             "AUTHORITY_PRIVATE_KEY_METADATA_INVALID")
    installed_manifest, installed_doc, installed_files = _load_installed_bundle(bundle)
    need(bundle_raw == installed_manifest, "AUTHORITY_INSTALLED_BUNDLE_MISMATCH")
    need(installed_doc["operator_uid"] == operator_uid and
         installed_doc["operator_id"] == operator_id, "BUNDLE_OPERATOR_MISMATCH")
    auth_doc = f3.parse(auth_raw, 32768)
    auth_stmt = auth_doc.get("statement")
    need(type(auth_stmt) is dict, "AUTHORIZATION_STATEMENT_MISSING")
    root_path, root_sha = f3._root_python_identity()
    need(Path(root_path) == Path("/usr/bin/python3.14"), "ROOT_RUNTIME_PATH_UNEXPECTED")
    now = datetime.now(timezone.utc)
    checked = f3.validate_authority(
        trust_raw=trust_raw, authorization_raw=auth_raw,
        revocation_raw=history[-1], f2_receipt_raw=f2_raw,
        f2_receipt_sha256=auth_stmt.get("f2_receipt_sha256"),
        bundle_manifest_raw=bundle_raw, operator_id=operator_id,
        operator_uid=operator_uid, now=now,
        root_runtime_sha256=root_sha, root_runtime_path=root_path,
        revocation_history=history)
    f2_doc = f2.validate(f2_raw, auth_stmt["f2_receipt_sha256"], operator_id,
                         operator_uid, "receipt-" + f2.parse(f2_raw)["receipt_id"] + ".json")
    current_boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    need(operator_gid == f2_doc["identity"]["gid"][0] and
         current_boot == f2_doc["identity"]["boot_id"] and
         os.uname().nodename == f2_doc["identity"]["host"] and
         os.uname().release == f2_doc["identity"]["kernel"],
         "CURRENT_OPERATOR_CONTEXT_MISMATCH")
    need(installed_doc["approved_head"] == f2_doc["source"]["head"] and
         installed_doc["approved_tree"] == f2_doc["source"]["tree"],
         "BUNDLE_F2_SOURCE_IDENTITY_MISMATCH")
    return {"meta": meta, "trust_raw": trust_raw, "authorization_raw": auth_raw,
            "f2_raw": f2_raw, "f2_doc": f2_doc, "bundle_raw": bundle_raw,
            "bundle_doc": installed_doc, "bundle_files": installed_files,
            "history": history, "checked": checked,
            "authorization_sha256": digest(auth_raw),
            "bundle_sha256": digest(bundle_raw),
            "attempt_id": auth_stmt["attempt_id"],
            "boot_id": current_boot}


def _review(authority_dir: Path, *, engine, bundle, journal, f2, f3,
            phase: str, expected: dict | None = None) -> dict:
    current = _read_authority(authority_dir, engine=engine, bundle=bundle, f2=f2, f3=f3)
    if expected is not None:
        need(current["authorization_sha256"] == expected["authorization_sha256"] and
             current["bundle_sha256"] == expected["bundle_sha256"] and
             current["attempt_id"] == expected["attempt_id"] and
             current["boot_id"] == expected["boot_id"],
             "AUTHORITY_IDENTITY_CHANGED_DURING_STAGE")
    current["phase"] = phase
    current["reviewed_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return current


def _candidate_payload(files: dict[str, bytes], head: str, engine) -> dict:
    b4, b9 = files["source/B4/source.py"], files["source/B9/source.py"]
    need(digest(b4) == engine.B4_SHA and digest(b9) == engine.B9_SHA,
         "SOURCE_PIN_MISMATCH")
    schema = "ARDREC-R189-F4-QUARANTINED-SOURCE-v2"
    b4_manifest = engine.canonical({"schema": schema + "-b4", "head": head,
        "source_sha256": engine.B4_SHA, "candidate_only": True,
        "root_install_authorized": False, "runtime_activated": False, "p8": "NO-GO"})
    b9_manifest = engine.canonical({"schema": schema + "-b9", "head": head,
        "source_sha256": engine.B9_SHA, "candidate_only": True,
        "root_install_authorized": False, "runtime_activated": False, "p8": "NO-GO"})
    return {"b4": {"source.py": b4, "manifest.json": b4_manifest},
            "b9": {"source.py": b9, "manifest.json": b9_manifest}}


def _read_root_state(path: Path, *, owner: int = 0) -> bytes:
    return _secure_file(path, owner=owner, limit=256 * 1024, mode=0o600)


def _append_journal(path: Path, record: dict, journal) -> dict:
    raw_record = journal.canonical(record)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and
             stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= journal.MAX_JOURNAL_BYTES,
             "JOURNAL_FILE_METADATA_INVALID")
        off = 0
        while off < len(raw_record):
            n = os.write(fd, raw_record[off:])
            need(n > 0, "JOURNAL_WRITE_SHORT")
            off += n
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    checked = journal.verify_records(_read_root_state(path),
        expected_attempt_id=record["attempt_id"],
        expected_authorization_sha256=record["authorization_sha256"],
        expected_bundle_sha256=record["bundle_sha256"])
    return checked


def _create_state_dir():
    _secure_directory(PARENT, owner=0)
    if not STATE.exists() and not STATE.is_symlink():
        os.mkdir(STATE, 0o700)
        os.chmod(STATE, 0o700)
        dfd = os.open(PARENT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    _secure_directory(STATE, owner=0, mode=0o700)
    need(STATE.stat().st_dev == PARENT.stat().st_dev, "STATE_FILESYSTEM_MISMATCH")


def _lock_state():
    path = STATE / "stage.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    st = os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and
         stat.S_IMODE(st.st_mode) == 0o600 and st.st_size == 0,
         "STAGE_LOCK_METADATA_INVALID")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise Refusal("CONCURRENT_R189_F4_STAGE") from exc
    return fd


def _write_once(path: Path, raw: bytes, engine) -> None:
    engine.write_file(path, raw)
    engine.fsync_dir(path.parent)
    engine.read_exact(path, raw, 0)


def _make_record(authority: dict, *, journal, sequence: int,
                 monotonic_start: int, previous: str, phase: str, event: str,
                 result_sha256: str = "0" * 64) -> dict:
    return journal.make_record(
        attempt_id=authority["attempt_id"],
        authorization_sha256=authority["authorization_sha256"],
        bundle_sha256=authority["bundle_sha256"],
        head=authority["bundle_doc"]["approved_head"],
        tree=authority["bundle_doc"]["approved_tree"],
        boot_id=authority["boot_id"], operator_uid=authority["meta"]["operator_uid"],
        sequence=sequence, phase=phase, event=event,
        previous_sha256=previous, monotonic_ns=time.monotonic_ns(),
        revocation_sha256=authority["checked"]["revocation_sha256"],
        revocation_sequence=authority["checked"]["revocation_sequence"],
        authority_check_sha256=digest(json.dumps(authority["checked"], sort_keys=True,
            separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")),
        result_sha256=result_sha256)


def _read_optional_root_file(path: Path) -> bytes | None:
    if not path.exists() and not path.is_symlink():
        return None
    return _secure_file(path, owner=0, limit=65536, mode=0o600)


def _receipt_bytes(authority: dict, *, journal_head: str,
                   payload: dict, engine, final_revocation_sha256: str | None = None,
                   final_revocation_sequence: int | None = None) -> bytes:
    body = {
        "schema": "ARDREC-R189-F4-SOURCE-STAGE-RECEIPT-v2",
        "attempt_id": authority["attempt_id"],
        "authorization_sha256": authority["authorization_sha256"],
        "bundle_manifest_sha256": authority["bundle_sha256"],
        "f2_receipt_sha256": authority["checked"]["f2_receipt_sha256"],
        "head": authority["bundle_doc"]["approved_head"],
        "tree": authority["bundle_doc"]["approved_tree"],
        "boot_id": authority["boot_id"],
        "operator_uid": authority["meta"]["operator_uid"],
        "journal_prefix_sha256": journal_head,
        "final_revocation_sha256": (final_revocation_sha256 or
            authority["checked"]["revocation_sha256"]),
        "final_revocation_sequence": (final_revocation_sequence or
            authority["checked"]["revocation_sequence"]),
        "candidates": {key: {"destination": str(PARENT / CANDIDATE_NAMES[key]),
                              "source_sha256": digest(content["source.py"]),
                              "manifest_sha256": digest(content["manifest.json"])}
                       for key, content in payload.items()},
        "candidate_only": True, "host_filesystem_mutation": True,
        "operational_state_change": False, "network_connections": 0,
        "vm_starts": 0, "runtime_activated": False,
        "physical_restoration": "NOT_PERFORMED_NOT_APPLICABLE_TO_CANDIDATE_STAGING",
        "root_install_authorized": False, "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO",
    }
    return engine.canonical({**body, "receipt_sha256": digest(engine.canonical(body))})


def _verify_receipt(raw: bytes, expected: bytes, engine) -> None:
    need(raw == expected, "TERMINAL_RECEIPT_MISMATCH")


def _elapsed(start_ns: int) -> None:
    need(time.monotonic_ns() - start_ns <= MAX_WINDOW_NS, "R189_F4_WINDOW_EXCEEDED")


def _stage_one(key: str, content: dict, *, engine) -> None:
    target = PARENT / CANDIDATE_NAMES[key]
    pending = STATE / ("pending-" + key)
    if (target.exists() or target.is_symlink()) and (pending.exists() or pending.is_symlink()):
        raise Refusal("PUBLISHED_AND_PENDING_BOTH_EXIST:" + key)
    if target.exists() or target.is_symlink():
        engine.verify_dir(target, content, 0)
        return
    if pending.exists() or pending.is_symlink():
        engine.verify_dir(pending, content, 0)
    else:
        engine.stage_dir(STATE, pending.name, content, 0)
    engine.noreplace(pending, target)
    engine.fsync_dir(PARENT)
    engine.fsync_dir(STATE)
    engine.verify_dir(target, content, 0)


def _preflight_storage(authority, journal) -> str:
    """Inspect V2 storage without mutating artifacts."""
    _secure_directory(PARENT, owner=0)

    def present(path):
        return path.exists() or path.is_symlink()

    candidates = [
        PARENT / name
        for name in CANDIDATE_NAMES.values()
    ]

    if not present(STATE):
        need(
            not any(present(path) for path in candidates),
            "ORPHAN_CANDIDATE_WITHOUT_JOURNAL",
        )
        return "ABSENT"

    _secure_directory(
        STATE, owner=0, mode=0o700
    )

    permitted = {
        "stage.lock",
        "journal.jsonl",
        "receipt.json",
        "pending-b4",
        "pending-b9",
    }

    need(
        {path.name for path in STATE.iterdir()} <= permitted,
        "STAGE_STATE_SCOPE_DRIFT",
    )

    journal_path = STATE / "journal.jsonl"

    if not present(journal_path):
        need(
            not any(present(path) for path in candidates),
            "ORPHAN_CANDIDATE_WITHOUT_JOURNAL",
        )
        need(
            not present(STATE / "receipt.json"),
            "ORPHAN_TERMINAL_RECEIPT",
        )
        need(
            not any(
                present(STATE / name)
                for name in ("pending-b4", "pending-b9")
            ),
            "ORPHAN_PENDING_WITHOUT_JOURNAL",
        )
        return "PRESENT"

    raw = _read_root_state(journal_path)

    history = journal.verify_records(
        raw,
        expected_attempt_id=authority["attempt_id"],
        expected_authorization_sha256=authority["authorization_sha256"],
        expected_bundle_sha256=authority["bundle_sha256"],
    )

    need(
        history["count"] > 0,
        "EMPTY_EXISTING_JOURNAL",
    )

    initial = history["records"][0]

    need(
        initial["head"] == authority["bundle_doc"]["approved_head"]
        and initial["tree"] == authority["bundle_doc"]["approved_tree"]
        and initial["boot_id"] == authority["boot_id"],
        "JOURNAL_SOURCE_IDENTITY_MISMATCH",
    )

    return "PRESENT"


def run_preflight(authority_dir: Path) -> dict:
    _root_entry()
    engine, bundle, journal, f2, f3 = _load_runtime()
    _manifest_raw, _manifest_doc, _files = _load_installed_bundle(bundle)
    authority = _review(authority_dir, engine=engine, bundle=bundle,
                        journal=journal, f2=f2, f3=f3, phase="PREFLIGHT")
    state_status = _preflight_storage(authority, journal)
    return {"status": "R189_F4_PREFLIGHT_PASS", "attempt_id": authority["attempt_id"],
            "head": authority["bundle_doc"]["approved_head"],
            "tree": authority["bundle_doc"]["approved_tree"],
            "revocation_sequence": authority["checked"]["revocation_sequence"],
            "state_directory": state_status, "candidate_only": True,
            "root_install_authorized": False, "network_connections": 0,
            "vm_starts": 0, "p8": "NO-GO"}


def run_stage(authority_dir: Path) -> dict:
    _root_entry()
    engine, bundle, journal, f2, f3 = _load_runtime()
    manifest_raw, manifest_doc, files = _load_installed_bundle(bundle)
    start_ns = time.monotonic_ns()
    authority = _review(authority_dir, engine=engine, bundle=bundle,
                        journal=journal, f2=f2, f3=f3, phase="BEFORE_JOURNAL")
    _elapsed(start_ns)
    _preflight_storage(authority, journal)
    _create_state_dir()
    lock_fd = _lock_state()
    try:
        permitted = {"stage.lock", "journal.jsonl", "receipt.json", "pending-b4", "pending-b9"}
        need({p.name for p in STATE.iterdir()} <= permitted, "STAGE_STATE_SCOPE_DRIFT")
        authority = _review(authority_dir, engine=engine, bundle=bundle,
                            journal=journal, f2=f2, f3=f3, phase="BEFORE_JOURNAL")
        _elapsed(start_ns)
        auth = f3.parse(authority["authorization_raw"], 32768)["statement"]
        _preflight_storage(authority, journal)
        payload = _candidate_payload(files, manifest_doc["approved_head"], engine)
        journal_path = STATE / "journal.jsonl"
        receipt_path = STATE / "receipt.json"
        raw_journal = _read_optional_root_file(journal_path)
        if raw_journal is None:
            need(not receipt_path.exists() and not receipt_path.is_symlink(), "ORPHAN_TERMINAL_RECEIPT")
            need(not any((PARENT / name).exists() or (PARENT / name).is_symlink()
                         for name in CANDIDATE_NAMES.values()), "ORPHAN_CANDIDATE_WITHOUT_JOURNAL")
            history = journal.verify_records(b"")
        else:
            history = journal.verify_records(raw_journal,
                expected_attempt_id=authority["attempt_id"],
                expected_authorization_sha256=authority["authorization_sha256"],
                expected_bundle_sha256=authority["bundle_sha256"])
            need(history["records"][0]["head"] == manifest_doc["approved_head"] and
                 history["records"][0]["tree"] == manifest_doc["approved_tree"] and
                 history["records"][0]["boot_id"] == authority["boot_id"],
                 "JOURNAL_SOURCE_IDENTITY_MISMATCH")
        b4_existing = PARENT / CANDIDATE_NAMES["b4"]
        b9_existing = PARENT / CANDIDATE_NAMES["b9"]
        need(not ((b9_existing.exists() or b9_existing.is_symlink()) and
                  not (b4_existing.exists() or b4_existing.is_symlink())),
             "B9_CANDIDATE_WITHOUT_B4")
        if history["count"] == 0:
            record = _make_record(authority, journal=journal, sequence=0,
                monotonic_start=start_ns, previous=journal.ZERO,
                phase="BEFORE_JOURNAL", event="RESERVED")
            history = _append_journal(journal_path, record, journal)
        else:
            need(history["records"][0]["event"] == "RESERVED", "JOURNAL_RESERVATION_INVALID")

        # Revalidate immediately before each candidate publication. The live
        # revocation history is read from the operator store on every review.
        if history["count"] == 1:
            authority = _review(authority_dir, engine=engine, bundle=bundle,
                journal=journal, f2=f2, f3=f3, phase="BEFORE_B4", expected=authority)
            _elapsed(start_ns)
            _stage_one("b4", payload["b4"], engine=engine)
            record = _make_record(authority, journal=journal, sequence=1,
                monotonic_start=start_ns, previous=history["head_sha256"],
                phase="BEFORE_B4", event="B4_READBACK_VERIFIED")
            history = _append_journal(journal_path, record, journal)
        else:
            engine.verify_dir(PARENT / CANDIDATE_NAMES["b4"], payload["b4"], 0)

        if history["count"] == 2:
            authority = _review(authority_dir, engine=engine, bundle=bundle,
                journal=journal, f2=f2, f3=f3, phase="BEFORE_B9", expected=authority)
            _elapsed(start_ns)
            _stage_one("b9", payload["b9"], engine=engine)
            record = _make_record(authority, journal=journal, sequence=2,
                monotonic_start=start_ns, previous=history["head_sha256"],
                phase="BEFORE_B9", event="B9_READBACK_VERIFIED")
            history = _append_journal(journal_path, record, journal)
        else:
            if history["count"] >= 3:
                engine.verify_dir(PARENT / CANDIDATE_NAMES["b9"], payload["b9"], 0)

        need(history["count"] >= 3, "STAGE_PHASES_INCOMPLETE")
        authority = _review(authority_dir, engine=engine, bundle=bundle,
            journal=journal, f2=f2, f3=f3, phase="BEFORE_RECEIPT", expected=authority)
        _elapsed(start_ns)
        for key in ("b4", "b9"):
            engine.verify_dir(PARENT / CANDIDATE_NAMES[key], payload[key], 0)
        receipt_prefix_sha = (history["records"][2]["record_sha256"]
                              if history["count"] == 4 else history["head_sha256"])
        terminal_rev_sha = (history["records"][3]["revocation_sha256"]
                            if history["count"] == 4 else None)
        terminal_rev_seq = (history["records"][3]["revocation_sequence"]
                            if history["count"] == 4 else None)
        receipt_expected = _receipt_bytes(authority,
            journal_head=receipt_prefix_sha, payload=payload, engine=engine,
            final_revocation_sha256=terminal_rev_sha,
            final_revocation_sequence=terminal_rev_seq)
        existing_receipt = _read_optional_root_file(receipt_path)
        if existing_receipt is None:
            need(history["count"] == 3, "RECEIPT_MISSING_AFTER_TERMINAL_JOURNAL")
            _write_once(receipt_path, receipt_expected, engine)
        else:
            _verify_receipt(existing_receipt, receipt_expected, engine)
        if history["count"] == 3:
            record = _make_record(authority, journal=journal, sequence=3,
                monotonic_start=start_ns, previous=history["head_sha256"],
                phase="BEFORE_RECEIPT", event="RECEIPT_COMMITTED",
                result_sha256=digest(receipt_expected))
            history = _append_journal(journal_path, record, journal)
        need(history["count"] == 4 and history["complete"], "JOURNAL_TERMINAL_STATE_INVALID")
        final_receipt = _secure_file(receipt_path, owner=0, limit=65536, mode=0o600)
        _verify_receipt(final_receipt, receipt_expected, engine)
        _elapsed(start_ns)
        return {"status": "R189_F4_CANDIDATES_STAGED_VERIFIED",
                "attempt_id": authority["attempt_id"],
                "journal_sha256": digest(_read_root_state(journal_path)),
                "journal_records": history["count"],
                "receipt_sha256": digest(final_receipt),
                "candidate_only": True, "host_filesystem_mutation": True,
                "operational_state_change": False, "network_connections": 0,
                "vm_starts": 0, "runtime_activated": False,
                "physical_restoration": "NOT_PERFORMED",
                "root_install_authorized": False,
                "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO"}
    finally:
        os.close(lock_fd)


def run_verify(authority_dir: Path = DEFAULT_AUTHORITY) -> dict:
    """Read-only verification of the terminal journal and receipt.

    This remains available after a later revocation: it reports the current
    revocation state but never reopens or repeats the one-shot staging action.
    """
    _root_entry()
    operator_uid, operator_gid, operator_name = _sudo_operator_identity()
    engine, bundle, journal, f2, f3 = _load_runtime()
    manifest_raw, manifest_doc, files = _load_installed_bundle(bundle)
    need(manifest_doc["operator_uid"] == operator_uid and
         manifest_doc["operator_id"] == operator_name,
         "VERIFY_BUNDLE_OPERATOR_MISMATCH")
    _secure_directory(PARENT, owner=0)
    _secure_directory(STATE, owner=0, mode=0o700)
    lock_path = STATE / "stage.lock"
    lock_fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        lock_st = os.fstat(lock_fd)
        need(stat.S_ISREG(lock_st.st_mode) and lock_st.st_uid == 0 and
             lock_st.st_nlink == 1 and stat.S_IMODE(lock_st.st_mode) == 0o600 and
             lock_st.st_size == 0, "VERIFY_LOCK_METADATA_INVALID")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refusal("STAGING_CURRENTLY_LOCKED") from exc
        raw_journal = _read_root_state(STATE / "journal.jsonl")
        history = journal.verify_records(raw_journal)
        need(history["count"] == 4 and history["complete"], "TERMINAL_JOURNAL_REQUIRED")
        auth_uid = history["records"][0]["operator_uid"]
        need(auth_uid == operator_uid, "VERIFY_OPERATOR_UID_MISMATCH")
        _secure_directory(authority_dir, owner=auth_uid, mode=0o700)
        meta_raw = _read_operator_file(authority_dir / "store.json", owner=auth_uid, limit=8192)
        meta = f3.parse(meta_raw, 8192)
        need(meta.get("operator_uid") == auth_uid, "VERIFY_OPERATOR_MISMATCH")
        trust_raw = _read_operator_file(authority_dir / "trust.json", owner=auth_uid, limit=8192)
        auth_raw = _read_operator_file(authority_dir / "authorization.json", owner=auth_uid, limit=32768)
        f2_raw = _read_operator_file(authority_dir / "f2-receipt.json", owner=auth_uid, limit=f2.MAX_BYTES)
        bundle_raw = _read_operator_file(authority_dir / "bundle-manifest.json", owner=auth_uid, limit=200000)
        need(bundle_raw == manifest_raw, "VERIFY_BUNDLE_MISMATCH")
        rev_names = sorted(p.name for p in authority_dir.iterdir() if REV_NAME.fullmatch(p.name))
        need(bool(rev_names) and rev_names == [f"revocation-{i:06d}.json" for i in range(1, len(rev_names)+1)],
             "VERIFY_REVOCATION_SEQUENCE_INVALID")
        rev_history = [_read_operator_file(authority_dir / n, owner=auth_uid, limit=32768) for n in rev_names]
        trust = f3.parse(trust_raw, 8192)
        auth_envelope = f3.parse(auth_raw, 32768)
        auth_stmt = engine.signed(auth_envelope, trust["authorization_signer"], f3.AUTH_PREFIX)
        rev_result = f3.validate_revocation_history(rev_history, trust=trust,
            authorization_raw=auth_raw, now=datetime.now(timezone.utc),
            allow_revoked=True, require_latest_fresh=False)
        need(auth_stmt["attempt_id"] == history["attempt_id"] and
             f3.sha(auth_raw) == history["authorization_sha256"] and
             auth_stmt["agent_bundle_sha256"] == history["bundle_sha256"] and
             f2.digest(f2_raw) == auth_stmt["f2_receipt_sha256"],
             "VERIFY_AUTHORITY_BINDING_INVALID")
        terminal = history["records"][3]
        need(1 <= terminal["revocation_sequence"] <= len(rev_history) and
             f3.sha(rev_history[terminal["revocation_sequence"]-1]) == terminal["revocation_sha256"],
             "VERIFY_TERMINAL_REVOCATION_NOT_IN_CHAIN")
        terminal_prefix = rev_history[:terminal["revocation_sequence"]]
        root_path, root_sha = f3._root_python_identity()
        terminal_time = f3.instant(terminal["checked_at"])
        terminal_checked = f3.validate_authority(
            trust_raw=trust_raw, authorization_raw=auth_raw,
            revocation_raw=terminal_prefix[-1], f2_receipt_raw=f2_raw,
            f2_receipt_sha256=auth_stmt["f2_receipt_sha256"],
            bundle_manifest_raw=bundle_raw, operator_id=meta["operator_id"],
            operator_uid=auth_uid, now=terminal_time,
            root_runtime_sha256=root_sha, root_runtime_path=root_path,
            revocation_history=terminal_prefix)
        terminal_check_sha = digest(json.dumps(terminal_checked, sort_keys=True,
            separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii"))
        need(terminal_check_sha == terminal["authority_check_sha256"],
             "VERIFY_TERMINAL_AUTHORITY_CHECK_HASH_MISMATCH")
        need(terminal_checked["revocation_sha256"] == terminal["revocation_sha256"] and
             terminal_checked["revocation_sequence"] == terminal["revocation_sequence"],
             "VERIFY_TERMINAL_AUTHORITY_CHECK_MISMATCH")
        f2_doc = f2.validate(f2_raw, auth_stmt["f2_receipt_sha256"],
            meta["operator_id"], auth_uid,
            "receipt-" + f2.parse(f2_raw)["receipt_id"] + ".json")
        need(f2_doc["identity"]["gid"][0] == operator_gid,
             "VERIFY_OPERATOR_GID_MISMATCH")
        need(f2_doc["source"]["head"] == manifest_doc["approved_head"] and
             f2_doc["source"]["tree"] == manifest_doc["approved_tree"] and
             f2_doc["identity"]["boot_id"] == terminal["boot_id"],
             "VERIFY_F2_SOURCE_BINDING_INVALID")
        payload = _candidate_payload(files, manifest_doc["approved_head"], engine)
        for key in ("b4", "b9"):
            engine.verify_dir(PARENT / CANDIDATE_NAMES[key], payload[key], 0)
        receipt_raw = _secure_file(STATE / "receipt.json", owner=0, limit=65536, mode=0o600)
        authority = {"attempt_id": history["attempt_id"],
            "authorization_sha256": history["authorization_sha256"],
            "bundle_sha256": history["bundle_sha256"],
            "checked": terminal_checked,
            "bundle_doc": manifest_doc, "boot_id": terminal["boot_id"],
            "meta": meta}
        expected_receipt = _receipt_bytes(authority,
            journal_head=history["records"][2]["record_sha256"],
            payload=payload, engine=engine,
            final_revocation_sha256=terminal["revocation_sha256"],
            final_revocation_sequence=terminal["revocation_sequence"])
        _verify_receipt(receipt_raw, expected_receipt, engine)
        need(digest(receipt_raw) == terminal["result_sha256"],
             "VERIFY_RECEIPT_NOT_BOUND_TO_JOURNAL")
        return {"status": "R189_F4_TERMINAL_RECEIPT_VERIFIED",
            "attempt_id": history["attempt_id"],
            "journal_sha256": digest(raw_journal),
            "receipt_sha256": digest(receipt_raw),
            "journal_records": 4, "candidate_only": True,
            "current_authorization_revoked": rev_result["revoked"],
            "root_install_authorized": False, "network_connections": 0,
            "vm_starts": 0, "runtime_activated": False,
            "p8": "NO-GO"}
    finally:
        os.close(lock_fd)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="ARDREC R189-F4 / agente root externo")
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--capabilities", action="store_true")
    actions.add_argument("--preflight", action="store_true")
    actions.add_argument("--stage", action="store_true")
    actions.add_argument("--verify", action="store_true")
    parser.add_argument("--authority-dir", type=Path, default=DEFAULT_AUTHORITY)
    args = parser.parse_args(argv)
    try:
        if args.capabilities:
            print("R189_F4_AGENT=EXTERNAL_ROOT_SOURCE_CANDIDATE")
            print("R189_F4_CANDIDATE_ONLY=YES")
            print("R189_F4_NETWORK=0")
            print("R189_F4_VM_STARTS=0")
            print("R189_F4_P8=NO-GO")
            return 0
        if args.preflight:
            result = run_preflight(args.authority_dir)
        elif args.verify:
            result = run_verify(args.authority_dir)
        else:
            result = run_stage(args.authority_dir)
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError, ImportError,
            RuntimeError, fcntl.error) as exc:
        code = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
        print("R189_F4_STOP=" + code[:160], file=sys.stderr)
        print("P8=NO-GO", file=sys.stderr)
        return 23


if __name__ == "__main__":
    raise SystemExit(main())
