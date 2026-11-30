"""R189-F3: signed, one-shot prospective authority bound to an F2 receipt.

This is a DEV authorization issuer/verifier for the narrowly scoped R189-F4
B4/B9 source-candidate staging operation. It does not authorize live B4/B9
execution, network traffic, VM start, A6, A9, pilot or definitive collection.
The authorization and revocation keys remain under the one human operator's
custody; distinct keys do not imply distinct people.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid
import zipfile

from ardrec.coordination import r146_independent_install as crypto
from ardrec.coordination import r163_single_operator_install_policy as legacy
from ardrec.coordination import r189_execution_identity as f2

SCHEMA = "ARDREC-R189-F3-SINGLE-OPERATOR-AUTHORITY-v2"
TRUST_SCHEMA = SCHEMA + "-trust"
AUTH_SCHEMA = SCHEMA + "-authorization"
REV_SCHEMA = SCHEMA + "-revocation"
AUTH_PREFIX = (AUTH_SCHEMA + "\x00").encode("ascii")
REV_PREFIX = (REV_SCHEMA + "\x00").encode("ascii")
STORE_SCHEMA = SCHEMA + "-private-store"
INPUT_SCHEMA = SCHEMA + "-root-input"
DEFAULT_STORE = Path("/home/cicada/ardrec-lab/r189-f3-v2/authority")
# Canonical system interpreter for the isolated root agent. The generic
# /usr/bin/python3 name is a symlink on Prometheus and is deliberately refused.
ROOT_PYTHON = Path("/usr/bin/python3.14")
ZERO_SHA = "0" * 64
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
OPERATOR = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
REASON = re.compile(r"[A-Z0-9_]{1,64}\Z")
MAX_DOC = 2 * 1024 * 1024
MAX_WINDOW_SECONDS = 60
MAX_REVOCATION_AGE_SECONDS = 60
STAGE_UNIT = "R189-F4-SOURCE-STAGE"
STAGE_SCENARIO = "R189-F4-SOURCE-STAGE-DEV"
STAGE_OPERATION = "STAGE_B4_B9_SOURCE_CANDIDATES"
STAGE_DESTINATIONS = ("r189-b4-source-candidate-v2", "r189-b9-source-candidate-v2")
STAGE_PHASE = "DEV"


def _root_python_identity() -> tuple[str, str]:
    """Return the pinned root interpreter path and digest after hard checks.

    The interpreter must be a canonical, non-symlink regular executable owned
    by root. Its complete parent chain must be root-owned and not writable by
    group/other. The opened inode is compared with the lstat result to close
    the path replacement race. A bounded isolated-mode probe confirms that
    the pinned executable is the interpreter actually invoked.
    """
    path = ROOT_PYTHON
    need(isinstance(path, Path) and path.is_absolute(),
         "ROOT_PYTHON_PATH_INVALID")
    try:
        initial = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise Refusal("ROOT_PYTHON_NOT_FOUND") from exc
    need(resolved == path and not stat.S_ISLNK(initial.st_mode),
         "ROOT_PYTHON_PATH_UNSAFE")
    need(stat.S_ISREG(initial.st_mode) and initial.st_uid == 0 and
         not (stat.S_IMODE(initial.st_mode) & 0o022) and
         (initial.st_mode & 0o111) != 0,
         "ROOT_PYTHON_FILE_METADATA_INVALID")

    for parent in path.parents:
        try:
            info = parent.lstat()
        except OSError as exc:
            raise Refusal("ROOT_PYTHON_PARENT_UNAVAILABLE") from exc
        need(not stat.S_ISLNK(info.st_mode) and stat.S_ISDIR(info.st_mode) and
             info.st_uid == 0 and
             not (stat.S_IMODE(info.st_mode) & 0o022),
             "ROOT_PYTHON_PARENT_METADATA_INVALID")

    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Refusal("ROOT_PYTHON_OPEN_FAILED") from exc
    try:
        opened = os.fstat(descriptor)
        need(stat.S_ISREG(opened.st_mode) and
             (opened.st_dev, opened.st_ino, opened.st_uid, opened.st_mode,
              opened.st_size) ==
             (initial.st_dev, initial.st_ino, initial.st_uid, initial.st_mode,
              initial.st_size),
             "ROOT_PYTHON_IDENTITY_CHANGED")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            need(total <= 128 * 1024 * 1024,
                 "ROOT_PYTHON_SIZE_LIMIT_EXCEEDED")
            digest.update(chunk)
        need(total == opened.st_size and total > 0,
             "ROOT_PYTHON_READ_INCOMPLETE")
        after = os.fstat(descriptor)
        need((after.st_dev, after.st_ino, after.st_size,
              after.st_mtime_ns, after.st_ctime_ns) ==
             (opened.st_dev, opened.st_ino, opened.st_size,
              opened.st_mtime_ns, opened.st_ctime_ns),
             "ROOT_PYTHON_CHANGED_DURING_READ")
    finally:
        os.close(descriptor)

    probe_code = (
        "import json,os,sys; "
        "print(json.dumps({'executable':os.path.realpath(sys.executable),"
        "'isolated':sys.flags.isolated,'dont_write_bytecode':sys.dont_write_bytecode,"
        "'version':list(sys.version_info[:2])},sort_keys=True))"
    )
    try:
        probe = subprocess.run(
            (str(path), "-I", "-B", "-c", probe_code),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False, timeout=5,
            close_fds=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
        need(probe.returncode == 0 and len(probe.stdout) <= 2048 and
             len(probe.stderr) <= 2048,
             "ROOT_PYTHON_PROBE_FAILED")
        observed = json.loads(probe.stdout.decode("ascii"))
    except (OSError, subprocess.SubprocessError, ValueError, UnicodeError) as exc:
        raise Refusal("ROOT_PYTHON_PROBE_FAILED") from exc
    need(observed == {
        "executable": str(path),
        "isolated": 1,
        "dont_write_bytecode": True,
        "version": [3, 14],
    }, "ROOT_PYTHON_RUNTIME_MISMATCH")
    return path.as_posix(), digest.hexdigest()


class Refusal(ValueError):
    """Stable fail-closed refusal code."""


def need(value: bool, code: str) -> None:
    if not value:
        raise Refusal(code)


def sha(raw: bytes) -> str:
    need(type(raw) is bytes, "BYTES_REQUIRED")
    return hashlib.sha256(raw).hexdigest()


def canonical(value: object) -> bytes:
    try:
        return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    except (TypeError, ValueError, UnicodeError, OverflowError) as exc:
        raise Refusal("JSON_NOT_CANONICALIZABLE") from exc


def _pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def parse(raw: bytes, limit: int = MAX_DOC) -> dict:
    need(type(raw) is bytes and 0 < len(raw) <= limit, "DOCUMENT_SIZE_INVALID")
    try:
        document = json.loads(raw.decode("ascii"), object_pairs_hook=_pairs,
                              parse_constant=lambda _: need(False, "NONFINITE_JSON"))
    except Refusal:
        raise
    except (ValueError, UnicodeError, TypeError, RecursionError) as exc:
        raise Refusal("DOCUMENT_JSON_INVALID") from exc
    need(type(document) is dict and canonical(document) == raw,
         "DOCUMENT_NOT_CANONICAL")
    return document


def utc(value: datetime) -> str:
    need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None,
         "CLOCK_NOT_AWARE")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def instant(value: str) -> datetime:
    need(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value),
         "TIMESTAMP_FORMAT_INVALID")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise Refusal("TIMESTAMP_VALUE_INVALID") from exc


def _private_directory(path: Path, *, create: bool = False) -> None:
    need(path.is_absolute() and not path.is_symlink(), "PRIVATE_DIRECTORY_PATH_INVALID")
    if create and not path.exists():
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
         stat.S_IMODE(st.st_mode) == 0o700, "PRIVATE_DIRECTORY_UNTRUSTED")


def _private_file(path: Path, *, limit: int = MAX_DOC) -> bytes:
    need(path.is_absolute() and not path.is_symlink(), "PRIVATE_FILE_PATH_INVALID")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and
         before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and
         0 < before.st_size <= limit, "PRIVATE_FILE_METADATA_INVALID")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        need((opened.st_dev, opened.st_ino, opened.st_size, opened.st_uid, opened.st_nlink) ==
             (before.st_dev, before.st_ino, before.st_size, before.st_uid, before.st_nlink),
             "PRIVATE_FILE_RACE")
        chunks = bytearray()
        while len(chunks) < opened.st_size:
            part = os.read(fd, min(65536, opened.st_size - len(chunks)))
            need(bool(part), "PRIVATE_FILE_SHORT_READ")
            chunks.extend(part)
        after = os.fstat(fd)
        need((opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) ==
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
             "PRIVATE_FILE_CHANGED_DURING_READ")
        return bytes(chunks)
    finally:
        os.close(fd)


def _write_once(path: Path, raw: bytes) -> None:
    need(path.is_absolute() and type(raw) is bytes and 0 < len(raw) <= MAX_DOC,
         "PRIVATE_WRITE_INVALID")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            need(count > 0, "PRIVATE_WRITE_SHORT")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _memfd(label: str, raw: bytes) -> int:
    need(hasattr(os, "memfd_create"), "LINUX_MEMFD_REQUIRED")
    fd = os.memfd_create(label, flags=os.MFD_CLOEXEC)
    offset = 0
    while offset < len(raw):
        count = os.write(fd, raw[offset:])
        need(count > 0, "MEMFD_WRITE_SHORT")
        offset += count
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate Ed25519 PEM in anonymous memory; return private/public bytes."""
    private_fd = os.memfd_create("ardrec-r189-f3-private", flags=os.MFD_CLOEXEC)
    public_fd = os.memfd_create("ardrec-r189-f3-public", flags=os.MFD_CLOEXEC)
    try:
        proc = subprocess.run(("/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                               "-out", f"/proc/self/fd/{private_fd}"),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False, timeout=5,
                              close_fds=True, pass_fds=(private_fd,),
                              env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        need(proc.returncode == 0 and len(proc.stdout) <= 1024 and len(proc.stderr) <= 1024,
             "ED25519_KEYGEN_FAILED")
        os.lseek(private_fd, 0, os.SEEK_SET)
        private = os.read(private_fd, 4096)
        need(0 < len(private) <= 4096, "ED25519_PRIVATE_KEY_INVALID")
        proc = subprocess.run(("/usr/bin/openssl", "pkey", "-in", f"/proc/self/fd/{private_fd}",
                               "-pubout", "-out", f"/proc/self/fd/{public_fd}"),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False, timeout=5,
                              close_fds=True, pass_fds=(private_fd, public_fd),
                              env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        need(proc.returncode == 0 and len(proc.stdout) <= 1024 and len(proc.stderr) <= 1024,
             "ED25519_PUBLIC_KEY_FAILED")
        os.lseek(public_fd, 0, os.SEEK_SET)
        public = os.read(public_fd, 4096)
        need(public.startswith(b"-----BEGIN PUBLIC KEY-----\n") and
             public.endswith(b"-----END PUBLIC KEY-----\n"), "ED25519_PUBLIC_KEY_FORMAT")
        return private, public
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal("ED25519_OPENSSL_UNAVAILABLE") from exc
    finally:
        os.close(private_fd)
        os.close(public_fd)


def sign(private_raw: bytes, prefix: bytes, statement: dict) -> dict:
    message = prefix + canonical(statement)
    key_fd = _memfd("ardrec-r189-f3-signing-key", private_raw)
    message_fd = _memfd("ardrec-r189-f3-signing-message", message)
    signature_fd = os.memfd_create("ardrec-r189-f3-signature", flags=os.MFD_CLOEXEC)
    try:
        proc = subprocess.run(("/usr/bin/openssl", "pkeyutl", "-sign", "-inkey",
                               f"/proc/self/fd/{key_fd}", "-rawin", "-in",
                               f"/proc/self/fd/{message_fd}", "-out",
                               f"/proc/self/fd/{signature_fd}"),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False, timeout=5,
                              close_fds=True, pass_fds=(key_fd, message_fd, signature_fd),
                              env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        need(proc.returncode == 0 and len(proc.stdout) <= 1024 and len(proc.stderr) <= 1024,
             "ED25519_SIGN_FAILED")
        os.lseek(signature_fd, 0, os.SEEK_SET)
        signature = os.read(signature_fd, 128)
        need(len(signature) == 64, "ED25519_SIGNATURE_LENGTH_INVALID")
        public_pem = _public_from_private(private_raw)
        key_id = sha(public_pem)[:24]
        return {"statement": statement, "signer_key_id": key_id,
                "signature_b64": base64.b64encode(signature).decode("ascii")}
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal("ED25519_SIGNER_UNAVAILABLE") from exc
    finally:
        for fd in (key_fd, message_fd, signature_fd):
            os.close(fd)


def _public_from_private(private_raw: bytes) -> bytes:
    key_fd = _memfd("ardrec-r189-f3-private-read", private_raw)
    public_fd = os.memfd_create("ardrec-r189-f3-public-read", flags=os.MFD_CLOEXEC)
    try:
        proc = subprocess.run(("/usr/bin/openssl", "pkey", "-in", f"/proc/self/fd/{key_fd}",
                               "-pubout", "-out", f"/proc/self/fd/{public_fd}"),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False, timeout=5,
                              close_fds=True, pass_fds=(key_fd, public_fd),
                              env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
        need(proc.returncode == 0, "ED25519_PUBLIC_KEY_READ_FAILED")
        os.lseek(public_fd, 0, os.SEEK_SET)
        return os.read(public_fd, 4096)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refusal("ED25519_OPENSSL_UNAVAILABLE") from exc
    finally:
        os.close(key_fd)
        os.close(public_fd)


def _signer(public_pem: bytes, key_id: str) -> dict:
    need(type(public_pem) is bytes and public_pem.startswith(b"-----BEGIN PUBLIC KEY-----\n") and
         public_pem.endswith(b"-----END PUBLIC KEY-----\n"), "PUBLIC_KEY_FORMAT_INVALID")
    return {"key_id": key_id, "public_key_pem": public_pem.decode("ascii")}


def _read_store(directory: Path) -> tuple[dict, bytes, bytes]:
    _private_directory(directory)
    meta = parse(_private_file(directory / "store.json", limit=8192), 8192)
    need(set(meta) == {"schema", "operator_id", "operator_uid", "created_at"} and
         meta["schema"] == STORE_SCHEMA and OPERATOR.fullmatch(meta["operator_id"]) and
         type(meta["operator_uid"]) is int and meta["operator_uid"] > 0,
         "PRIVATE_STORE_METADATA_INVALID")
    auth_key = _private_file(directory / "authorization-private.pem", limit=4096)
    rev_key = _private_file(directory / "revocation-private.pem", limit=4096)
    return meta, auth_key, rev_key


def initialize_store(directory: Path, operator_id: str) -> dict:
    need(os.geteuid() > 0, "ROOT_FORBIDDEN")
    need(type(operator_id) is str and OPERATOR.fullmatch(operator_id), "OPERATOR_ID_INVALID")
    parent = directory.parent
    need(parent.is_absolute(), "STORE_PARENT_INVALID")
    for ancestor in reversed(parent.parents):
        if ancestor == Path("/"):
            continue
        if not ancestor.exists():
            ancestor.mkdir(mode=0o700)
            os.chmod(ancestor, 0o700)
        st = ancestor.lstat()
        need(stat.S_ISDIR(st.st_mode) and not ancestor.is_symlink() and
             st.st_uid in (0, os.geteuid()) and
             (not (st.st_mode & 0o022) or bool(st.st_mode & stat.S_ISVTX)),
             "STORE_ANCESTOR_UNTRUSTED")
    if not parent.exists():
        parent.mkdir(mode=0o700)
        os.chmod(parent, 0o700)
    _private_directory(parent)
    # The final authority directory is private; never follow a symlink or overwrite keys.
    need(not directory.exists() and not directory.is_symlink(), "AUTHORITY_STORE_ALREADY_EXISTS")
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    try:
        auth_private, auth_public = generate_keypair()
        rev_private, rev_public = generate_keypair()
        auth_id, rev_id = sha(auth_public)[:24], sha(rev_public)[:24]
        need(auth_id != rev_id and auth_public != rev_public, "SIGNING_KEYS_NOT_DISTINCT")
        trust = {"schema": TRUST_SCHEMA,
                 "authorization_signer": _signer(auth_public, auth_id),
                 "revocation_signer": _signer(rev_public, rev_id),
                 "custody_mode": "SINGLE_HUMAN_OPERATOR",
                 "human_operators": 1,
                 "independent_authority": False,
                 "claims_verified_signer_independence": False}
        legacy_trust = {"schema": legacy.TRUST_SCHEMA,
                        "authorization_signer": trust["authorization_signer"],
                        "revocation_signer": trust["revocation_signer"]}
        meta = {"schema": STORE_SCHEMA, "operator_id": operator_id,
                "operator_uid": os.geteuid(), "created_at": utc(datetime.now(timezone.utc))}
        _write_once(directory / "authorization-private.pem", auth_private)
        _write_once(directory / "revocation-private.pem", rev_private)
        _write_once(directory / "trust.json", canonical(trust))
        _write_once(directory / "r163-trust.json", canonical(legacy_trust))
        _write_once(directory / "store.json", canonical(meta))
        return {"status": "AUTHORITY_STORE_CREATED", "operator_id": operator_id,
                "operator_uid": os.geteuid(), "human_operators": 1,
                "independent_authority": False, "private_keys_printed": False,
                "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO"}
    except BaseException:
        # Preserve partial key-generation evidence; never delete or silently retry.
        raise


def _f2_receipt(receipt_path: Path, expected_sha: str, operator_id: str, uid: int) -> tuple[dict, bytes]:
    need(receipt_path.is_absolute() and not receipt_path.is_symlink(), "F2_RECEIPT_PATH_INVALID")
    raw = _private_file(receipt_path, limit=f2.MAX_BYTES)
    doc = f2.validate(raw, expected_sha, operator_id, uid, receipt_path.name)
    observed = datetime.fromisoformat(doc["observed_at"])
    now = datetime.now(timezone.utc)
    age = (now - observed).total_seconds()
    need(0 <= age <= MAX_WINDOW_SECONDS, "F2_RECEIPT_STALE")
    return doc, raw


def _bundle_manifest(path: Path, head: str, tree: str,
                     operator_uid: int, operator_id: str) -> tuple[dict, bytes]:
    need(path.is_absolute() and not path.is_symlink(), "BUNDLE_MANIFEST_PATH_INVALID")
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 200000, "BUNDLE_MANIFEST_FILE_INVALID")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need((before.st_dev, before.st_ino, before.st_size) == (st.st_dev, st.st_ino, st.st_size),
             "BUNDLE_MANIFEST_RACE")
        raw = bytearray()
        while len(raw) < before.st_size:
            part = os.read(fd, min(65536, before.st_size-len(raw)))
            need(bool(part), "BUNDLE_MANIFEST_SHORT_READ")
            raw.extend(part)
        after = os.fstat(fd)
        need((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
             "BUNDLE_MANIFEST_CHANGED")
        raw = bytes(raw)
    finally:
        os.close(fd)
    doc = parse(raw, 200000)
    expected_inventory = sha(canonical({"B4/source.py": crypto.B4_SHA,
                                        "B9/source.py": crypto.B9_SHA}))
    files = doc.get("files")
    need(doc.get("schema") == "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v2" and
         doc.get("approved_head") == head and doc.get("approved_tree") == tree and
         doc.get("operator_uid") == operator_uid and doc.get("operator_id") == operator_id and
         doc.get("inventory_sha256") == expected_inventory and type(files) is dict and
         files.get("source/B4/source.py") == crypto.B4_SHA and
         files.get("source/B9/source.py") == crypto.B9_SHA and
         doc.get("custody_mode") == "SINGLE_HUMAN_OPERATOR" and
         doc.get("independent_authority") is False and
         doc.get("operational_activation") is False and
         doc.get("root_install_authorized") is False and
         doc.get("candidate_only") is True and doc.get("network_traffic_authorized") is False and
         doc.get("p8") == "NO-GO", "BUNDLE_MANIFEST_SCOPE_INVALID")
    return doc, raw


def _source_inventory(head: str) -> dict:
    b4_path = f2.ROOT / "scripts/ardrec_p14_r130_b4_root_guard_v2.py"
    b9_path = f2.ROOT / "scripts/ardrec_p14_r130_b9_ftp_executor_v2.py"
    b4_raw, b9_raw = b4_path.read_bytes(), b9_path.read_bytes()
    need(sha(b4_raw) == crypto.B4_SHA and sha(b9_raw) == crypto.B9_SHA,
         "B4_B9_SOURCE_PIN_INVALID")
    inventory = {"B4/source.py": sha(b4_raw), "B9/source.py": sha(b9_raw)}
    return {"inventory_sha256": sha(canonical(inventory)), "files": inventory}


def _make_r163_documents(*, meta, trust, auth_private, rev_private, f2_doc,
                         inventory_sha256, bundle_sha256, now, session):
    start, end = utc(now), utc(now + timedelta(seconds=MAX_WINDOW_SECONDS))
    claim = {
        "schema": legacy.AUTH_SCHEMA, "session": session,
        "head": f2_doc["source"]["head"], "tree": f2_doc["source"]["tree"],
        "boot_id": f2_doc["identity"]["boot_id"],
        "operator_uid": meta["operator_uid"], "operator_id": meta["operator_id"],
        "custody_mode": "SINGLE_HUMAN_OPERATOR", "independent_authority": False,
        "claims_verified_signer_independence": False,
        "source_b4_sha256": crypto.B4_SHA, "source_b9_sha256": crypto.B9_SHA,
        "inventory_sha256": inventory_sha256, "agent_bundle_sha256": bundle_sha256,
        "action": "INSTALL_B4_B9_ONLY", "destinations": list(crypto.DESTINATIONS),
        "valid_from": start, "valid_until": end, "one_shot": True,
        "network_traffic_authorized": False, "vm_start_authorized": False,
        "automatic_execution_authorized": False, "grants_root_privileges": False,
        "root_authority_bootstrap_required": True, "p8": "NO-GO",
    }
    auth_envelope = sign(auth_private, legacy.AUTH_PREFIX, claim)
    auth_raw = canonical(auth_envelope)
    rev = {"schema": legacy.REV_SCHEMA, "session": session,
           "authorization_sha256": sha(auth_raw), "issued_at": utc(now),
           "valid_until": utc(now + timedelta(seconds=30)),
           "revoked": False, "reason_code": "ACTIVE"}
    rev_raw = canonical(sign(rev_private, legacy.REV_PREFIX, rev))
    return auth_raw, rev_raw


def validate_revocation_history(history_raws: list[bytes], *, trust: dict,
                                authorization_raw: bytes, now: datetime,
                                allow_revoked: bool = False,
                                require_latest_fresh: bool = True) -> dict:
    need(type(history_raws) is list and 0 < len(history_raws) <= 1000,
         "REVOCATION_HISTORY_INVALID")
    need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None,
         "REVOCATION_CLOCK_INVALID")
    previous = ZERO_SHA
    auth_sha = sha(authorization_raw)
    authorization = parse(authorization_raw, 32768)["statement"]
    latest = None
    previous_revoked = False
    previous_issued = None
    for expected_sequence, raw in enumerate(history_raws, 1):
        envelope = parse(raw, 32768)
        statement = crypto.signed(envelope, trust["revocation_signer"], REV_PREFIX)
        need(set(statement) == {"schema", "authorization_sha256", "authorization_id",
             "attempt_id", "sequence", "previous_sha256", "issued_at", "valid_until",
             "revoked", "reason_code"} and statement["schema"] == REV_SCHEMA and
             statement["authorization_sha256"] == auth_sha and
             statement["authorization_id"] == authorization["authorization_id"] and
             statement["attempt_id"] == authorization["attempt_id"] and
             type(statement["sequence"]) is int and statement["sequence"] == expected_sequence and
             statement["previous_sha256"] == previous and type(statement["revoked"]) is bool and
             type(statement["reason_code"]) is str and REASON.fullmatch(statement["reason_code"]),
             "REVOCATION_HISTORY_CHAIN_INVALID")
        issued, expires = instant(statement["issued_at"]), instant(statement["valid_until"])
        need(issued < expires and 0 < (expires-issued).total_seconds() <= MAX_REVOCATION_AGE_SECONDS and
             (previous_issued is None or issued >= previous_issued),
             "REVOCATION_HISTORY_TIME_INVALID")
        need(not previous_revoked, "REVOCATION_HISTORY_RESURRECTION")
        previous = sha(raw)
        previous_revoked = statement["revoked"]
        previous_issued = issued
        latest = statement
    if require_latest_fresh:
        issued, expires = instant(latest["issued_at"]), instant(latest["valid_until"])
        current = now.astimezone(timezone.utc)
        need(issued <= current < expires and
             0 <= (current-issued).total_seconds() <= MAX_REVOCATION_AGE_SECONDS,
             "REVOCATION_LATEST_STALE")
    need(allow_revoked or latest["revoked"] is False, "R189_AUTHORIZATION_REVOKED")
    return {"latest": latest, "head_sha256": previous,
            "sequence": latest["sequence"], "revoked": latest["revoked"]}


def validate_authority(*, trust_raw: bytes, authorization_raw: bytes,
                       revocation_raw: bytes, f2_receipt_raw: bytes,
                       f2_receipt_sha256: str, bundle_manifest_raw: bytes,
                       operator_id: str, operator_uid: int,
                       now: datetime, root_runtime_sha256: str,
                       root_runtime_path: str,
                       revocation_history: list[bytes] | None = None) -> dict:
    trust = parse(trust_raw, 8192)
    need(set(trust) == {"schema", "authorization_signer", "revocation_signer",
                        "custody_mode", "human_operators", "independent_authority",
                        "claims_verified_signer_independence"} and
         trust["schema"] == TRUST_SCHEMA and trust["custody_mode"] == "SINGLE_HUMAN_OPERATOR" and
         type(trust["human_operators"]) is int and trust["human_operators"] == 1 and
         trust["independent_authority"] is False and
         trust["claims_verified_signer_independence"] is False,
         "R189_TRUST_SCOPE_INVALID")
    auth_signer, rev_signer = trust["authorization_signer"], trust["revocation_signer"]
    auth_pem, rev_pem = crypto.signer(auth_signer), crypto.signer(rev_signer)
    need(auth_signer["key_id"] != rev_signer["key_id"] and sha(auth_pem) != sha(rev_pem),
         "R189_SIGNING_KEYS_NOT_DISTINCT")
    receipt_doc = parse(f2_receipt_raw, f2.MAX_BYTES)
    f2_doc = f2.validate(f2_receipt_raw, f2_receipt_sha256, operator_id,
                         operator_uid, "receipt-" + receipt_doc["receipt_id"] + ".json")
    bundle = parse(bundle_manifest_raw, 200000)
    expected_inventory = sha(canonical({"B4/source.py": crypto.B4_SHA,
                                        "B9/source.py": crypto.B9_SHA}))
    bundle_files = bundle.get("files")
    need(bundle.get("schema") == "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v2" and
         bundle.get("approved_head") == f2_doc["source"]["head"] and
         bundle.get("approved_tree") == f2_doc["source"]["tree"] and
         bundle.get("operator_uid") == operator_uid and bundle.get("operator_id") == operator_id and
         bundle.get("inventory_sha256") == expected_inventory and type(bundle_files) is dict and
         bundle_files.get("source/B4/source.py") == crypto.B4_SHA and
         bundle_files.get("source/B9/source.py") == crypto.B9_SHA and
         bundle.get("custody_mode") == "SINGLE_HUMAN_OPERATOR" and
         bundle.get("independent_authority") is False and
         bundle.get("operational_activation") is False and
         bundle.get("root_install_authorized") is False and
         bundle.get("candidate_only") is True and
         bundle.get("network_traffic_authorized") is False and
         bundle.get("p8") == "NO-GO", "R189_BUNDLE_BINDING_INVALID")
    envelope = parse(authorization_raw, 32768)
    stmt = crypto.signed(envelope, auth_signer, AUTH_PREFIX)
    fields = {"schema", "authorization_id", "session", "attempt_id", "attempt_number",
              "maximum_attempts", "phase", "unit_id", "service", "scenario_id", "operation",
              "head", "tree", "boot_id", "operator_uid", "operator_id", "f2_receipt_sha256",
              "operator_runtime_sha256", "root_runtime_sha256", "root_runtime_path", "agent_bundle_sha256",
              "inventory_sha256", "source_b4_sha256", "source_b9_sha256", "destinations",
              "valid_from", "valid_until", "limits", "candidate_only", "physical_state_change",
              "custody_mode", "human_operators", "independent_authority",
              "claims_verified_signer_independence", "root_install_authorized",
              "network_traffic_authorized", "vm_start_authorized",
              "automatic_execution_authorized", "a6", "a9", "p7", "p8"}
    need(set(stmt) == fields, "R189_AUTHORIZATION_FIELDS_INVALID")
    expected = {"schema": AUTH_SCHEMA, "phase": STAGE_PHASE, "unit_id": STAGE_UNIT,
                "service": "NONE", "scenario_id": STAGE_SCENARIO,
                "operation": STAGE_OPERATION, "head": f2_doc["source"]["head"],
                "tree": f2_doc["source"]["tree"], "boot_id": f2_doc["identity"]["boot_id"],
                "operator_uid": operator_uid, "operator_id": operator_id,
                "f2_receipt_sha256": f2_receipt_sha256,
                "operator_runtime_sha256": f2_doc["runtime_sha256"],
                "root_runtime_path": ROOT_PYTHON.as_posix(),
                "agent_bundle_sha256": sha(bundle_manifest_raw),
                "inventory_sha256": expected_inventory,
                "source_b4_sha256": crypto.B4_SHA, "source_b9_sha256": crypto.B9_SHA,
                "destinations": list(STAGE_DESTINATIONS), "attempt_number": 1,
                "maximum_attempts": 1, "candidate_only": True,
                "physical_state_change": False, "custody_mode": "SINGLE_HUMAN_OPERATOR",
                "human_operators": 1, "independent_authority": False,
                "claims_verified_signer_independence": False,
                "root_install_authorized": False, "network_traffic_authorized": False,
                "vm_start_authorized": False, "automatic_execution_authorized": False,
                "a6": "ND", "a9": "NOT_PUBLISHED", "p7": "DRAFT_NOT_FROZEN",
                "p8": "NO-GO"}
    need(all(type(stmt[k]) is type(v) and stmt[k] == v for k, v in expected.items()),
         "R189_AUTHORIZATION_SCOPE_INVALID")
    need(type(stmt["authorization_id"]) is str and HEX32.fullmatch(stmt["authorization_id"]) and
         type(stmt["attempt_id"]) is str and HEX32.fullmatch(stmt["attempt_id"]) and
         type(stmt["session"]) is str and re.fullmatch(r"[a-f0-9]{16}", stmt["session"]),
         "R189_AUTHORIZATION_ID_INVALID")
    need(type(stmt["root_runtime_sha256"]) is str and HEX64.fullmatch(stmt["root_runtime_sha256"]),
         "R189_ROOT_RUNTIME_HASH_INVALID")
    need(type(stmt["root_runtime_path"]) is str and
         stmt["root_runtime_path"] == ROOT_PYTHON.as_posix(),
         "R189_ROOT_RUNTIME_PATH_INVALID")
    expected_limits = {"maximum_attempts": 1, "maximum_duration_seconds": 60,
                       "maximum_output_bytes": 65536, "maximum_transfer_bytes": 0,
                       "maximum_connections": 0, "maximum_vm_starts": 0,
                       "autonomous_restore_seconds": 45, "window_seconds": 60}
    need(type(stmt["limits"]) is dict and canonical(stmt["limits"]) == canonical(expected_limits),
         "R189_LIMITS_INVALID")
    need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None,
         "R189_CLOCK_NOT_AWARE")
    start, end = instant(stmt["valid_from"]), instant(stmt["valid_until"])
    now = now.astimezone(timezone.utc)
    need(start < end and (end-start).total_seconds() <= MAX_WINDOW_SECONDS and
         start <= now < end, "R189_AUTHORIZATION_WINDOW_INVALID")
    need(root_runtime_sha256 == stmt["root_runtime_sha256"],
         "R189_ROOT_RUNTIME_MISMATCH")
    need(root_runtime_path == stmt["root_runtime_path"],
         "R189_ROOT_RUNTIME_PATH_MISMATCH")
    rev_envelope = parse(revocation_raw, 32768)
    rev = crypto.signed(rev_envelope, rev_signer, REV_PREFIX)
    need(set(rev) == {"schema", "authorization_sha256", "authorization_id", "attempt_id",
                      "sequence", "previous_sha256", "issued_at", "valid_until",
                      "revoked", "reason_code"} and rev["schema"] == REV_SCHEMA and
         rev["authorization_sha256"] == sha(authorization_raw) and
         rev["authorization_id"] == stmt["authorization_id"] and
         rev["attempt_id"] == stmt["attempt_id"] and type(rev["sequence"]) is int and
         rev["sequence"] >= 1 and type(rev["previous_sha256"]) is str and
         HEX64.fullmatch(rev["previous_sha256"]) and type(rev["revoked"]) is bool and
         type(rev["reason_code"]) is str and REASON.fullmatch(rev["reason_code"]),
         "R189_REVOCATION_SCOPE_INVALID")
    issued, expiry = instant(rev["issued_at"]), instant(rev["valid_until"])
    need(start <= issued <= now < expiry and
         0 <= (now-issued).total_seconds() <= MAX_REVOCATION_AGE_SECONDS and
         0 < (expiry-issued).total_seconds() <= MAX_REVOCATION_AGE_SECONDS,
         "R189_REVOCATION_STALE")
    if revocation_history is None:
        need(rev["sequence"] == 1 and rev["previous_sha256"] == ZERO_SHA,
             "R189_REVOCATION_HISTORY_REQUIRED")
        history_result = validate_revocation_history([revocation_raw], trust=trust,
            authorization_raw=authorization_raw, now=now, allow_revoked=False)
    else:
        history_result = validate_revocation_history(revocation_history, trust=trust,
            authorization_raw=authorization_raw, now=now, allow_revoked=False)
        need(history_result["latest"] == rev, "R189_REVOCATION_NOT_LATEST")
    return {"schema": SCHEMA + "-checked", "authorization_sha256": sha(authorization_raw),
            "revocation_sha256": sha(revocation_raw), "f2_receipt_sha256": f2_receipt_sha256,
            "authorization_id": stmt["authorization_id"], "attempt_id": stmt["attempt_id"],
            "revocation_sequence": history_result["sequence"],
            "revocation_history_head": history_result["head_sha256"],
            "phase": stmt["phase"], "unit_id": stmt["unit_id"], "operation": stmt["operation"],
            "attempts_remaining": 0, "cryptographic_signatures_verified": True,
            "human_operators": 1, "human_independence_verified": False,
            "root_install_authorized": False, "network_traffic_authorized": False,
            "vm_start_authorized": False, "a6": "ND", "a9": "NOT_PUBLISHED",
            "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO"}


def issue_f4_stage(*, directory: Path, receipt_path: Path, receipt_sha256: str,
                   bundle_manifest_path: Path) -> dict:
    meta, auth_private, rev_private = _read_store(directory)
    need(os.geteuid() == meta["operator_uid"], "OPERATOR_UID_CHANGED")
    f2_doc, f2_raw = _f2_receipt(receipt_path, receipt_sha256, meta["operator_id"], meta["operator_uid"])
    bundle, bundle_raw = _bundle_manifest(bundle_manifest_path, f2_doc["source"]["head"],
                                          f2_doc["source"]["tree"],
                                          meta["operator_uid"], meta["operator_id"])
    inventory = _source_inventory(f2_doc["source"]["head"])
    now = datetime.now(timezone.utc).replace(microsecond=0)
    auth_id, attempt_id = uuid.uuid4().hex, uuid.uuid4().hex
    session = uuid.uuid4().hex[:16]
    root_runtime_path, root_runtime_sha = _root_python_identity()
    auth = {
        "schema": AUTH_SCHEMA, "authorization_id": auth_id, "session": session,
        "attempt_id": attempt_id, "attempt_number": 1, "maximum_attempts": 1,
        "phase": STAGE_PHASE, "unit_id": STAGE_UNIT, "service": "NONE",
        "scenario_id": STAGE_SCENARIO, "operation": STAGE_OPERATION,
        "head": f2_doc["source"]["head"], "tree": f2_doc["source"]["tree"],
        "boot_id": f2_doc["identity"]["boot_id"],
        "operator_uid": meta["operator_uid"], "operator_id": meta["operator_id"],
        "f2_receipt_sha256": receipt_sha256,
        "operator_runtime_sha256": f2_doc["runtime_sha256"],
        "root_runtime_sha256": root_runtime_sha,
        "root_runtime_path": root_runtime_path,
        "agent_bundle_sha256": sha(bundle_raw),
        "inventory_sha256": inventory["inventory_sha256"],
        "source_b4_sha256": crypto.B4_SHA, "source_b9_sha256": crypto.B9_SHA,
        "destinations": list(STAGE_DESTINATIONS),
        "valid_from": utc(now), "valid_until": utc(now + timedelta(seconds=MAX_WINDOW_SECONDS)),
        "limits": {"maximum_attempts": 1, "maximum_duration_seconds": 60,
                    "maximum_output_bytes": 65536, "maximum_transfer_bytes": 0,
                    "maximum_connections": 0, "maximum_vm_starts": 0,
                    "autonomous_restore_seconds": 45, "window_seconds": 60},
        "candidate_only": True, "physical_state_change": False,
        "custody_mode": "SINGLE_HUMAN_OPERATOR", "human_operators": 1,
        "independent_authority": False, "claims_verified_signer_independence": False,
        "root_install_authorized": False, "network_traffic_authorized": False,
        "vm_start_authorized": False, "automatic_execution_authorized": False,
        "a6": "ND", "a9": "NOT_PUBLISHED",
        "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO",
    }
    auth_raw = canonical(sign(auth_private, AUTH_PREFIX, auth))
    rev = {"schema": REV_SCHEMA, "authorization_sha256": sha(auth_raw),
           "authorization_id": auth_id, "attempt_id": attempt_id,
           "sequence": 1, "previous_sha256": ZERO_SHA,
           "issued_at": utc(now), "valid_until": utc(now + timedelta(seconds=MAX_REVOCATION_AGE_SECONDS)),
           "revoked": False, "reason_code": "ACTIVE"}
    rev_raw = canonical(sign(rev_private, REV_PREFIX, rev))
    r163_auth_raw, r163_rev_raw = _make_r163_documents(
        meta=meta, trust=None, auth_private=auth_private, rev_private=rev_private,
        f2_doc=f2_doc, inventory_sha256=inventory["inventory_sha256"],
        bundle_sha256=sha(bundle_raw), now=now, session=session)
    trust_raw = _private_file(directory / "trust.json", limit=8192)
    r163_trust_raw = _private_file(directory / "r163-trust.json", limit=8192)
    validate_authority(trust_raw=trust_raw, authorization_raw=auth_raw,
        revocation_raw=rev_raw, f2_receipt_raw=f2_raw, f2_receipt_sha256=receipt_sha256,
        bundle_manifest_raw=bundle_raw, operator_id=meta["operator_id"],
        operator_uid=meta["operator_uid"], now=now,
        root_runtime_sha256=root_runtime_sha, root_runtime_path=root_runtime_path)
    legacy.validate(trust_raw=r163_trust_raw, authorization_raw=r163_auth_raw,
        revocation_raw=r163_rev_raw, head=f2_doc["source"]["head"],
        tree=f2_doc["source"]["tree"], boot_id=f2_doc["identity"]["boot_id"],
        inventory_sha256=inventory["inventory_sha256"], agent_bundle_sha256=sha(bundle_raw),
        operator_uid=meta["operator_uid"], operator_id=meta["operator_id"], now=now)
    _write_once(directory / "f2-receipt.json", f2_raw)
    _write_once(directory / "bundle-manifest.json", bundle_raw)
    _write_once(directory / "authorization.json", auth_raw)
    _write_once(directory / "r163-authorization.json", r163_auth_raw)
    _write_once(directory / "revocation-000001.json", rev_raw)
    _write_once(directory / "r163-revocation-000001.json", r163_rev_raw)
    return {"status": "R189_F3_AUTHORIZATION_ISSUED", "authorization_id": auth_id,
            "attempt_id": attempt_id, "attempt_number": 1, "maximum_attempts": 1,
            "phase": STAGE_PHASE, "unit_id": STAGE_UNIT, "operation": STAGE_OPERATION,
            "authorization_sha256": sha(auth_raw), "revocation_sha256": sha(rev_raw),
            "f2_receipt_sha256": receipt_sha256, "agent_bundle_sha256": sha(bundle_raw),
            "network_traffic_authorized": False, "vm_start_authorized": False,
            "root_install_authorized": False, "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO"}


def _load_authority_documents(directory: Path):
    meta, _, _ = _read_store(directory)
    trust_raw = _private_file(directory / "trust.json", limit=8192)
    r163_trust_raw = _private_file(directory / "r163-trust.json", limit=8192)
    auth_raw = _private_file(directory / "authorization.json", limit=32768)
    r163_auth_raw = _private_file(directory / "r163-authorization.json", limit=32768)
    rev_paths = sorted(directory.glob("revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    r163_rev_paths = sorted(directory.glob("r163-revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    need(bool(rev_paths) and bool(r163_rev_paths), "REVOCATION_MISSING")
    history_raws = [_private_file(path, limit=32768) for path in rev_paths]
    r163_rev_raw = _private_file(r163_rev_paths[-1], limit=32768)
    f2_raw = _private_file(directory / "f2-receipt.json", limit=f2.MAX_BYTES)
    bundle_raw = _private_file(directory / "bundle-manifest.json", limit=200000)
    return (meta, trust_raw, r163_trust_raw, auth_raw, r163_auth_raw,
            history_raws, r163_rev_raw, f2_raw, bundle_raw)


def verify_store(directory: Path, *, now: datetime | None = None) -> dict:
    (meta, trust_raw, r163_trust_raw, auth_raw, r163_auth_raw,
     history_raws, r163_rev_raw, f2_raw, bundle_raw) = _load_authority_documents(directory)
    trust = parse(trust_raw, 8192)
    latest = parse(history_raws[-1], 32768)
    rev_result = validate_revocation_history(history_raws, trust=trust,
        authorization_raw=auth_raw, now=(now or datetime.now(timezone.utc)), allow_revoked=True)
    stmt = parse(auth_raw, 32768)["statement"]
    need(rev_result["latest"] == latest["statement"], "REVOCATION_LATEST_MISMATCH")
    if rev_result["revoked"]:
        return {"status": "REVOKED", "sequence": rev_result["sequence"],
                "authorization_sha256": sha(auth_raw), "revocation_history_head": rev_result["head_sha256"],
                "network_traffic_authorized": False, "p8": "NO-GO"}
    root_runtime_path, root_runtime_sha = _root_python_identity()
    result = validate_authority(trust_raw=trust_raw, authorization_raw=auth_raw,
        revocation_raw=history_raws[-1], f2_receipt_raw=f2_raw,
        f2_receipt_sha256=stmt["f2_receipt_sha256"], bundle_manifest_raw=bundle_raw,
        operator_id=meta["operator_id"], operator_uid=meta["operator_uid"],
        now=(now or datetime.now(timezone.utc)),
        root_runtime_sha256=root_runtime_sha,
        root_runtime_path=root_runtime_path,
        revocation_history=history_raws)
    r163_trust = parse(r163_trust_raw, 8192)
    r163_inventory = sha(canonical({"B4/source.py": crypto.B4_SHA,
                                    "B9/source.py": crypto.B9_SHA}))
    legacy.validate(trust_raw=r163_trust_raw, authorization_raw=r163_auth_raw,
        revocation_raw=r163_rev_raw, head=stmt["head"], tree=stmt["tree"],
        boot_id=stmt["boot_id"], inventory_sha256=r163_inventory,
        agent_bundle_sha256=stmt["agent_bundle_sha256"],
        operator_uid=meta["operator_uid"], operator_id=meta["operator_id"],
        now=(now or datetime.now(timezone.utc)))
    return {"status": "VALID", **result, "r163_legacy_policy": "PASS",
            "revocation_sequence": rev_result["sequence"],
            "revocation_history_head": rev_result["head_sha256"]}


def _signed_auth_statement(directory: Path) -> tuple[dict, bytes, dict]:
    trust = parse(_private_file(directory / "trust.json", limit=8192), 8192)
    raw = _private_file(directory / "authorization.json", limit=32768)
    statement = crypto.signed(parse(raw, 32768), trust["authorization_signer"], AUTH_PREFIX)
    need(statement.get("schema") == AUTH_SCHEMA, "R189_AUTHORIZATION_SCHEMA_INVALID")
    return statement, raw, trust


def _signed_legacy_auth(directory: Path) -> tuple[dict, bytes, dict]:
    trust = parse(_private_file(directory / "r163-trust.json", limit=8192), 8192)
    raw = _private_file(directory / "r163-authorization.json", limit=32768)
    statement = crypto.signed(parse(raw, 32768), trust["authorization_signer"], legacy.AUTH_PREFIX)
    need(statement.get("schema") == legacy.AUTH_SCHEMA, "R163_AUTHORIZATION_SCHEMA_INVALID")
    return statement, raw, trust


def _latest_revocation(directory: Path) -> tuple[Path, bytes, int]:
    paths = sorted(directory.glob("revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    need(bool(paths), "REVOCATION_MISSING")
    path = paths[-1]
    raw = _private_file(path, limit=32768)
    document = parse(raw, 32768)
    statement = document.get("statement")
    need(type(statement) is dict and type(statement.get("sequence")) is int and
         path.name == f"revocation-{statement['sequence']:06d}.json",
         "REVOCATION_SEQUENCE_FILENAME_MISMATCH")
    return path, raw, statement["sequence"]


def revoke(directory: Path, reason_code: str) -> dict:
    meta, _, rev_private = _read_store(directory)
    need(os.geteuid() == meta["operator_uid"], "OPERATOR_UID_CHANGED")
    need(type(reason_code) is str and REASON.fullmatch(reason_code), "REVOCATION_REASON_INVALID")
    auth_stmt, auth_raw, trust = _signed_auth_statement(directory)
    _, previous_raw, sequence = _latest_revocation(directory)
    history_paths = sorted(directory.glob("revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    history_raws = [_private_file(path, limit=32768) for path in history_paths]
    history = validate_revocation_history(history_raws, trust=trust,
        authorization_raw=auth_raw, now=datetime.now(timezone.utc),
        allow_revoked=False, require_latest_fresh=False)
    need(history["sequence"] == sequence and history["head_sha256"] == sha(previous_raw),
         "REVOCATION_HISTORY_HEAD_MISMATCH")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    statement = {"schema": REV_SCHEMA, "authorization_sha256": sha(auth_raw),
                 "authorization_id": auth_stmt["authorization_id"],
                 "attempt_id": auth_stmt["attempt_id"], "sequence": sequence + 1,
                 "previous_sha256": sha(previous_raw), "issued_at": utc(now),
                 "valid_until": utc(now + timedelta(seconds=30)),
                 "revoked": True, "reason_code": reason_code}
    raw = canonical(sign(rev_private, REV_PREFIX, statement))
    _write_once(directory / f"revocation-{sequence+1:06d}.json", raw)
    r163_stmt, r163_auth_raw, _ = _signed_legacy_auth(directory)
    r163_rev = {"schema": legacy.REV_SCHEMA, "session": r163_stmt["session"],
                "authorization_sha256": sha(r163_auth_raw), "issued_at": utc(now),
                "valid_until": utc(now + timedelta(seconds=30)), "revoked": True,
                "reason_code": reason_code}
    r163_raw = canonical(sign(rev_private, legacy.REV_PREFIX, r163_rev))
    r163_paths = sorted(directory.glob("r163-revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    next_r163 = max((int(path.stem.split("-")[-1]) for path in r163_paths), default=0) + 1
    _write_once(directory / f"r163-revocation-{next_r163:06d}.json", r163_raw)
    return {"status": "R189_F3_AUTHORIZATION_REVOKED", "sequence": sequence+1,
            "revocation_sha256": sha(raw), "reason_code": reason_code,
            "root_install_authorized": False, "network_traffic_authorized": False,
            "p8": "NO-GO"}


def refresh_revocation(directory: Path) -> dict:
    meta, _, rev_private = _read_store(directory)
    need(os.geteuid() == meta["operator_uid"], "OPERATOR_UID_CHANGED")
    auth_stmt, auth_raw, trust = _signed_auth_statement(directory)
    _, previous_raw, sequence = _latest_revocation(directory)
    history_paths = sorted(directory.glob("revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    history_raws = [_private_file(path, limit=32768) for path in history_paths]
    history = validate_revocation_history(history_raws, trust=trust,
        authorization_raw=auth_raw, now=datetime.now(timezone.utc),
        allow_revoked=False, require_latest_fresh=False)
    need(history["sequence"] == sequence and history["head_sha256"] == sha(previous_raw),
         "REVOCATION_HISTORY_HEAD_MISMATCH")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    need(instant(auth_stmt["valid_from"]) <= now < instant(auth_stmt["valid_until"]),
         "AUTHORIZATION_EXPIRED_CANNOT_REFRESH")
    statement = {"schema": REV_SCHEMA, "authorization_sha256": sha(auth_raw),
                 "authorization_id": auth_stmt["authorization_id"],
                 "attempt_id": auth_stmt["attempt_id"], "sequence": sequence + 1,
                 "previous_sha256": sha(previous_raw), "issued_at": utc(now),
                 "valid_until": utc(now + timedelta(seconds=MAX_REVOCATION_AGE_SECONDS)),
                 "revoked": False, "reason_code": "ACTIVE_REFRESH"}
    raw = canonical(sign(rev_private, REV_PREFIX, statement))
    _write_once(directory / f"revocation-{sequence+1:06d}.json", raw)
    r163_stmt, r163_auth_raw, r163_trust = _signed_legacy_auth(directory)
    r163_rev = {"schema": legacy.REV_SCHEMA, "session": r163_stmt["session"],
                "authorization_sha256": sha(r163_auth_raw), "issued_at": utc(now),
                "valid_until": utc(now + timedelta(seconds=30)), "revoked": False,
                "reason_code": "ACTIVE_REFRESH"}
    r163_raw = canonical(sign(rev_private, legacy.REV_PREFIX, r163_rev))
    r163_paths = sorted(directory.glob("r163-revocation-[0-9][0-9][0-9][0-9][0-9][0-9].json"))
    _write_once(directory / f"r163-revocation-{len(r163_paths)+1:06d}.json", r163_raw)
    return {"status": "R189_F3_REVOCATION_REFRESHED", "sequence": sequence+1,
            "revocation_sha256": sha(raw), "valid_for_seconds": MAX_REVOCATION_AGE_SECONDS,
            "network_traffic_authorized": False, "p8": "NO-GO"}


def export_input(directory: Path, output: Path) -> dict:
    (meta, trust_raw, r163_trust_raw, auth_raw, r163_auth_raw,
     history_raws, r163_rev_raw, f2_raw, bundle_raw) = _load_authority_documents(directory)
    need(output.is_absolute() and not output.exists() and not output.is_symlink(),
         "INPUT_ARCHIVE_DESTINATION_EXISTS")
    _private_directory(output.parent)
    # Verify the complete signed chain, including a terminal revocation, before export.
    trust = parse(trust_raw, 8192)
    auth_stmt = crypto.signed(parse(auth_raw, 32768), trust["authorization_signer"], AUTH_PREFIX)
    need(auth_stmt.get("schema") == AUTH_SCHEMA, "R189_AUTHORIZATION_SCHEMA_INVALID")
    rev_result = validate_revocation_history(history_raws, trust=trust,
        authorization_raw=auth_raw, now=datetime.now(timezone.utc), allow_revoked=True)
    r163_trust = parse(r163_trust_raw, 8192)
    r163_stmt = crypto.signed(parse(r163_auth_raw, 32768), r163_trust["authorization_signer"], legacy.AUTH_PREFIX)
    r163_rev = crypto.signed(parse(r163_rev_raw, 32768), r163_trust["revocation_signer"], legacy.REV_PREFIX)
    f2_doc = f2.validate(f2_raw, auth_stmt["f2_receipt_sha256"],
        meta["operator_id"], meta["operator_uid"],
        "receipt-" + parse(f2_raw)["receipt_id"] + ".json")
    bundle_doc = parse(bundle_raw, 200000)
    need(sha(bundle_raw) == auth_stmt["agent_bundle_sha256"] and
         bundle_doc.get("approved_head") == auth_stmt["head"] and
         bundle_doc.get("approved_tree") == auth_stmt["tree"] and
         f2_doc["source"]["head"] == auth_stmt["head"] and
         f2_doc["source"]["tree"] == auth_stmt["tree"] and
         r163_stmt.get("schema") == legacy.AUTH_SCHEMA and
         r163_stmt.get("head") == auth_stmt["head"] and
         r163_stmt.get("tree") == auth_stmt["tree"] and
         r163_stmt.get("boot_id") == auth_stmt["boot_id"] and
         r163_stmt.get("operator_uid") == auth_stmt["operator_uid"] and
         r163_stmt.get("operator_id") == auth_stmt["operator_id"] and
         r163_stmt.get("inventory_sha256") == auth_stmt["inventory_sha256"] and
         r163_stmt.get("agent_bundle_sha256") == auth_stmt["agent_bundle_sha256"] and
         r163_rev.get("schema") == legacy.REV_SCHEMA and
         r163_rev.get("authorization_sha256") == sha(r163_auth_raw) and
         r163_rev.get("session") == r163_stmt.get("session") and
         r163_rev.get("revoked") is rev_result["revoked"],
         "R163_REVOCATION_BINDING_INVALID")
    entries = {
        "f2-receipt.json": f2_raw,
        "bundle-manifest.json": bundle_raw,
        "r189-trust.json": trust_raw,
        "r189-authorization.json": auth_raw,
        "r163-trust.json": r163_trust_raw,
        "r163-authorization.json": r163_auth_raw,
        "r163-revocation.json": r163_rev_raw,
    }
    for index, raw in enumerate(history_raws, 1):
        entries[f"r189-revocation-history/{index:06d}.json"] = raw
    latest_revocation = history_raws[-1]
    entries["r189-revocation.json"] = latest_revocation
    manifest = {"schema": INPUT_SCHEMA,
                "files_sha256": {k: sha(v) for k,v in sorted(entries.items())},
                "operator_id": meta["operator_id"], "operator_uid": meta["operator_uid"],
                "authorization_id": auth_stmt["authorization_id"],
                "attempt_id": auth_stmt["attempt_id"],
                "revocation_sequence": rev_result["sequence"],
                "revocation_history_head": rev_result["head_sha256"],
                "revoked": rev_result["revoked"],
                "human_operators": 1, "independent_authority": False,
                "network_traffic_authorized": False, "p8": "NO-GO"}
    entries["manifest.json"] = canonical(manifest)
    tmp = output.with_name("." + output.name + ".pending")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in sorted(entries.items()):
                info = zipfile.ZipInfo(name, date_time=(1980,1,1,0,0,0))
                info.compress_type = zipfile.ZIP_STORED
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                archive.writestr(info, raw)
        wfd = os.open(tmp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try: os.fsync(wfd)
        finally: os.close(wfd)
        os.link(tmp, output, follow_symlinks=False)
        os.unlink(tmp)
        dfd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    except BaseException:
        # Keep the pending archive for forensic inspection.
        raise
    return {"status": "R189_F3_ROOT_INPUT_EXPORTED", "path": str(output),
            "sha256": sha(output.read_bytes()), "entries": len(entries),
            "revocation_sequence": rev_result["sequence"],
            "revoked": rev_result["revoked"], "private_keys_included": False,
            "network_traffic_authorized": False, "p8": "NO-GO"}


def capabilities() -> dict:
    return {"schema": SCHEMA + "-capabilities", "human_operators": 1,
            "logical_roles": 6, "signatures": "ED25519", "one_shot_attempt": True,
            "authorization_window_seconds": MAX_WINDOW_SECONDS,
            "revocation_freshness_seconds": MAX_REVOCATION_AGE_SECONDS,
            "phase": "DEV_ONLY", "operation": STAGE_OPERATION,
            "network_traffic_authorized": False, "vm_start_authorized": False,
            "root_install_authorized": False, "a6": "ND", "a9": "NOT_PUBLISHED",
            "p7": "DRAFT_NOT_FROZEN", "p8": "NO-GO"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="ARDREC R189-F3 / autoridad monousuario DEV")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("capacidades")
    init = sub.add_parser("inicializar")
    init.add_argument("--operator-id", required=True)
    init.add_argument("--store", type=Path, default=DEFAULT_STORE)
    issue = sub.add_parser("autorizar-f4")
    issue.add_argument("--store", type=Path, default=DEFAULT_STORE)
    issue.add_argument("--receipt", type=Path, required=True)
    issue.add_argument("--sha256", required=True)
    issue.add_argument("--bundle-manifest", type=Path, required=True)
    ver = sub.add_parser("verificar")
    ver.add_argument("--store", type=Path, default=DEFAULT_STORE)
    refresh = sub.add_parser("refrescar-revocacion")
    refresh.add_argument("--store", type=Path, default=DEFAULT_STORE)
    rev = sub.add_parser("revocar")
    rev.add_argument("--store", type=Path, default=DEFAULT_STORE)
    rev.add_argument("--reason-code", required=True)
    exp = sub.add_parser("exportar")
    exp.add_argument("--store", type=Path, default=DEFAULT_STORE)
    exp.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "capacidades":
            result = capabilities()
        elif args.action == "inicializar":
            result = initialize_store(args.store, args.operator_id)
        elif args.action == "autorizar-f4":
            result = issue_f4_stage(directory=args.store, receipt_path=args.receipt,
                                    receipt_sha256=args.sha256,
                                    bundle_manifest_path=args.bundle_manifest)
        elif args.action == "verificar":
            result = verify_store(args.store)
        elif args.action == "refrescar-revocacion":
            result = refresh_revocation(args.store)
        elif args.action == "revocar":
            result = revoke(args.store, args.reason_code)
        else:
            result = export_input(args.store, args.output)
        sys.stdout.buffer.write(canonical(result))
        return 0
    except (Refusal, crypto.Refusal, legacy.Refusal, f2.Stop, OSError, ValueError,
            KeyError, TypeError, OverflowError, subprocess.SubprocessError) as exc:
        code = str(exc) if isinstance(exc, (Refusal, crypto.Refusal, legacy.Refusal, f2.Stop)) else type(exc).__name__
        print("R189_F3_STOP=" + code[:120], file=sys.stderr)
        print("P8=NO-GO", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
