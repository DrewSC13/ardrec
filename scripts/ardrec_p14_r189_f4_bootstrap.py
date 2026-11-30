#!/usr/bin/env python3
"""One-time external installation of the R189-F4 root agent bundle.

The bootstrap only copies a verified candidate-only bundle to /opt. It never
runs the agent, stages candidates, starts a VM, or opens network connections.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import stat
import sys
import zipfile

INSTALL_ROOT = Path("/opt/ardrec/r189-f4-agent-v2")
B4_SHA = "f64ce5f8c31cd80f98d07f47eb99728e15e406a66b697044e3d5eefd6a3f73e8"
B9_SHA = "c3c840f66476f3f0bbd87e48f657fdc6270e09b57b130eaf9c5b3cb68980cbd3"
FILES = {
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


class Refusal(ValueError):
    pass


def need(ok, code):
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


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def read_bundle(path: Path, operator_uid: int):
    need(path.is_absolute() and not path.is_symlink(), "BUNDLE_PATH_INVALID")
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid == operator_uid and
         st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600 and
         0 < st.st_size <= 4_000_000, "BUNDLE_FILE_METADATA_INVALID")
    try:
        archive_context = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise Refusal("BUNDLE_ZIP_INVALID") from exc
    with archive_context as archive:
        infos = archive.infolist()
        names = [x.filename for x in infos]
        need(len(names) == len(set(names)) and set(names) == FILES | {"manifest.json"},
             "BUNDLE_ENTRY_SCOPE_INVALID")
        need(archive.testzip() is None, "BUNDLE_CRC_INVALID")
        files = {}
        for item in infos:
            parts = Path(item.filename).parts
            mode = item.external_attr >> 16
            need(parts and all(x not in ("", ".", "..") for x in parts) and
                 "\\" not in item.filename and stat.S_ISREG(mode) and
                 item.file_size <= 1_000_000, "BUNDLE_ENTRY_UNSAFE")
            files[item.filename] = archive.read(item)
    manifest_raw = files.pop("manifest.json")
    doc = json.loads(manifest_raw.decode("ascii"), object_pairs_hook=unique_pairs)
    need(type(doc) is dict and canonical(doc) == manifest_raw and set(doc) == {
        "schema", "approved_head", "approved_tree", "operator_uid", "operator_id",
        "files", "inventory_sha256", "custody_mode", "independent_authority",
        "operational_activation", "root_install_authorized", "candidate_only",
        "network_traffic_authorized", "p8"}, "BUNDLE_MANIFEST_INVALID")
    need(type(doc.get("operator_uid")) is int and doc["operator_uid"] > 0 and
         type(doc.get("operator_id")) is str and
         re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", doc["operator_id"]) and
         type(doc.get("approved_head")) is str and
         re.fullmatch(r"[0-9a-f]{40}", doc["approved_head"]) and
         type(doc.get("approved_tree")) is str and
         re.fullmatch(r"[0-9a-f]{40}", doc["approved_tree"]) and
         doc["schema"] == "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v2" and
         doc["operator_uid"] == operator_uid and
         doc["custody_mode"] == "SINGLE_HUMAN_OPERATOR" and
         doc["independent_authority"] is False and
         doc["operational_activation"] is False and
         doc["root_install_authorized"] is False and
         doc["candidate_only"] is True and
         doc["network_traffic_authorized"] is False and doc["p8"] == "NO-GO",
         "BUNDLE_AUTHORITY_SCOPE_INVALID")
    need(type(doc["files"]) is dict and set(doc["files"]) == FILES and
         all(type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v)
             for v in doc["files"].values()),
         "BUNDLE_FILE_MANIFEST_INVALID")
    for name, raw in files.items():
        need(sha(raw) == doc["files"][name], "BUNDLE_FILE_HASH_MISMATCH:" + name)
    need(sha(files["source/B4/source.py"]) == B4_SHA and
         sha(files["source/B9/source.py"]) == B9_SHA,
         "BUNDLE_SOURCE_PIN_INVALID")
    inventory = canonical({"B4/source.py": B4_SHA, "B9/source.py": B9_SHA})
    need(sha(inventory) == doc["inventory_sha256"], "BUNDLE_INVENTORY_INVALID")
    return manifest_raw, doc, files


def write_file(path: Path, raw: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            need(count > 0, "BOOTSTRAP_WRITE_SHORT")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--operator-uid", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        operator_uid, operator_gid, operator_name = _sudo_operator_identity()
        need(args.operator_uid == operator_uid,
             "BOOTSTRAP_SINGLE_OPERATOR_CONTEXT_INVALID")
        need(sys.flags.isolated == 1 and sys.dont_write_bytecode and
             Path(sys.executable).resolve() == Path("/usr/bin/python3.14"),
             "BOOTSTRAP_RUNTIME_INVALID")
        manifest_raw, manifest, files = read_bundle(args.bundle, operator_uid)
        need(manifest.get("operator_id") == operator_name,
             "BOOTSTRAP_OPERATOR_ID_MISMATCH")
        opt = Path("/opt")
        opt_st = opt.lstat()
        need(stat.S_ISDIR(opt_st.st_mode) and opt_st.st_uid == 0 and
             not (stat.S_IMODE(opt_st.st_mode) & 0o022), "BOOTSTRAP_OPT_UNSAFE")
        ardrec = Path("/opt/ardrec")
        if not ardrec.exists() and not ardrec.is_symlink():
            os.mkdir(ardrec, 0o755)
            os.chown(ardrec, 0, 0)
            dfd = os.open(opt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        ardrec_st = ardrec.lstat()
        need(stat.S_ISDIR(ardrec_st.st_mode) and ardrec_st.st_uid == 0 and
             not stat.S_ISLNK(ardrec_st.st_mode) and
             not (stat.S_IMODE(ardrec_st.st_mode) & 0o022),
             "BOOTSTRAP_PARENT_UNSAFE")
        need(not INSTALL_ROOT.exists() and not INSTALL_ROOT.is_symlink(),
             "BOOTSTRAP_INSTALLATION_ALREADY_EXISTS")
        os.mkdir(INSTALL_ROOT, 0o700)
        os.chown(INSTALL_ROOT, 0, 0)
        try:
            for name, raw in sorted({**files, "manifest.json": manifest_raw}.items()):
                parts = Path(name).parts
                parent = INSTALL_ROOT
                for part in parts[:-1]:
                    parent = parent / part
                    if not parent.exists() and not parent.is_symlink():
                        os.mkdir(parent, 0o700)
                        os.chown(parent, 0, 0)
                    st = parent.lstat()
                    need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and
                         not stat.S_ISLNK(st.st_mode) and
                         stat.S_IMODE(st.st_mode) == 0o700,
                         "BOOTSTRAP_DIRECTORY_UNSAFE")
                write_file(INSTALL_ROOT.joinpath(*parts), raw)
            for directory, _dirs, _files in os.walk(INSTALL_ROOT):
                os.chown(directory, 0, 0)
                os.chmod(directory, 0o700)
                dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            for name, expected in manifest["files"].items():
                target = INSTALL_ROOT / name
                raw = target.read_bytes()
                st = target.lstat()
                need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
                     st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600 and
                     sha(raw) == expected, "BOOTSTRAP_POSTINSTALL_VERIFY_FAILED:" + name)
        except BaseException:
            # Preserve partial root-owned installation for forensic review.
            raise
        print("R189_F4_BOOTSTRAP=PASS")
        print("INSTALL_ROOT=" + str(INSTALL_ROOT))
        print("MANIFEST_SHA256=" + sha(manifest_raw))
        print("FILES_INSTALLED=" + str(len(files)))
        print("AGENT_EXECUTION=NOT_PERFORMED")
        print("STAGING=NOT_PERFORMED")
        print("NETWORK=0 VM_STARTS=0 P8=NO-GO")
        return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        code = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
        print("R189_F4_BOOTSTRAP_STOP=" + code[:160], file=sys.stderr)
        print("P8=NO-GO", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
