"""R189-F4 reproducible root-agent bundle construction and verification."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import zipfile

from ardrec.coordination import r146_independent_install as crypto

SCHEMA = "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v2"
HISTORICAL_SCHEMA = "ARDREC-R189-F4-ROOT-SOURCE-BUNDLE-v1"
SOURCE_BRANCH = "feat/r189-f4-coexistence-v2"
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
PERSON = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")

FILES = (
    "installer.py",
    "runtime/ardrec/__init__.py",
    "runtime/ardrec/coordination/__init__.py",
    "runtime/ardrec/coordination/r146_independent_install.py",
    "runtime/ardrec/coordination/r163_single_operator_install_policy.py",
    "runtime/ardrec/coordination/r189_single_operator_profile.py",
    "runtime/ardrec/coordination/r189_execution_identity.py",
    "runtime/ardrec/coordination/r189_single_operator_authority.py",
    "runtime/ardrec/coordination/r189_f4_journal.py",
    "runtime/ardrec/coordination/r189_f4_bundle.py",
    "source/B4/source.py",
    "source/B9/source.py",
)

SOURCE_MAP = {
    "installer.py": "scripts/ardrec_p14_r189_f4_root_agent.py",
    "runtime/ardrec/coordination/r146_independent_install.py": "src/ardrec/coordination/r146_independent_install.py",
    "runtime/ardrec/coordination/r163_single_operator_install_policy.py": "src/ardrec/coordination/r163_single_operator_install_policy.py",
    "runtime/ardrec/coordination/r189_single_operator_profile.py": "src/ardrec/coordination/r189_single_operator_profile.py",
    "runtime/ardrec/coordination/r189_execution_identity.py": "src/ardrec/coordination/r189_execution_identity.py",
    "runtime/ardrec/coordination/r189_single_operator_authority.py": "src/ardrec/coordination/r189_single_operator_authority.py",
    "runtime/ardrec/coordination/r189_f4_journal.py": "src/ardrec/coordination/r189_f4_journal.py",
    "runtime/ardrec/coordination/r189_f4_bundle.py": "src/ardrec/coordination/r189_f4_bundle.py",
    "source/B4/source.py": "scripts/ardrec_p14_r130_b4_root_guard_v2.py",
    "source/B9/source.py": "scripts/ardrec_p14_r130_b9_ftp_executor_v2.py",
}


class Refusal(ValueError):
    pass


def need(condition: bool, code: str) -> None:
    if not condition:
        raise Refusal(code)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value: object) -> bytes:
    try:
        return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    except (TypeError, ValueError, UnicodeError, OverflowError) as exc:
        raise Refusal("BUNDLE_NOT_CANONICALIZABLE") from exc


def parse(raw: bytes, limit: int = 200_000) -> dict:
    need(type(raw) is bytes and 0 < len(raw) <= limit, "BUNDLE_MANIFEST_SIZE_INVALID")
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "BUNDLE_DUPLICATE_KEY")
            result[key] = value
        return result
    try:
        doc = json.loads(raw.decode("ascii"), object_pairs_hook=pairs,
                         parse_constant=lambda _x: need(False, "BUNDLE_NONFINITE"))
    except Refusal:
        raise
    except (ValueError, UnicodeError, TypeError, RecursionError) as exc:
        raise Refusal("BUNDLE_JSON_INVALID") from exc
    need(type(doc) is dict and canonical(doc) == raw, "BUNDLE_NOT_CANONICAL")
    return doc


def inventory_sha256() -> str:
    return sha(canonical({"B4/source.py": crypto.B4_SHA,
                          "B9/source.py": crypto.B9_SHA}))


def build_manifest(files: dict[str, bytes], *, head: str, tree: str,
                   operator_uid: int, operator_id: str) -> bytes:
    need(type(files) is dict and set(files) == set(FILES), "BUNDLE_FILE_SCOPE_INVALID")
    need(type(head) is str and HEX40.fullmatch(head), "BUNDLE_HEAD_INVALID")
    need(type(tree) is str and HEX40.fullmatch(tree), "BUNDLE_TREE_INVALID")
    need(type(operator_uid) is int and operator_uid > 0, "BUNDLE_UID_INVALID")
    need(type(operator_id) is str and PERSON.fullmatch(operator_id), "BUNDLE_OPERATOR_INVALID")
    need(all(type(raw) is bytes and 0 < len(raw) <= 1_000_000 for raw in files.values()),
         "BUNDLE_FILE_BYTES_INVALID")
    need(sum(map(len, files.values())) <= 3_000_000, "BUNDLE_TOTAL_SIZE_INVALID")
    need(sha(files["source/B4/source.py"]) == crypto.B4_SHA, "BUNDLE_B4_PIN_INVALID")
    need(sha(files["source/B9/source.py"]) == crypto.B9_SHA, "BUNDLE_B9_PIN_INVALID")
    return canonical({
        "schema": SCHEMA, "approved_head": head, "approved_tree": tree,
        "operator_uid": operator_uid, "operator_id": operator_id,
        "files": {name: sha(raw) for name, raw in sorted(files.items())},
        "inventory_sha256": inventory_sha256(),
        "custody_mode": "SINGLE_HUMAN_OPERATOR",
        "independent_authority": False, "operational_activation": False,
        "root_install_authorized": False, "candidate_only": True,
        "network_traffic_authorized": False, "p8": "NO-GO",
    })


def verify_manifest(manifest_raw: bytes, files: dict[str, bytes]) -> dict:
    doc = parse(manifest_raw)
    need(set(doc) == {"schema", "approved_head", "approved_tree", "operator_uid",
         "operator_id", "files", "inventory_sha256", "custody_mode",
         "independent_authority", "operational_activation", "root_install_authorized",
         "candidate_only", "network_traffic_authorized", "p8"},
         "BUNDLE_MANIFEST_FIELDS_INVALID")
    expected = build_manifest(files, head=doc["approved_head"], tree=doc["approved_tree"],
                              operator_uid=doc["operator_uid"], operator_id=doc["operator_id"])
    need(doc["schema"] in (SCHEMA, HISTORICAL_SCHEMA),
         "BUNDLE_SCHEMA_INVALID")
    if doc["schema"] == HISTORICAL_SCHEMA:
        historical = parse(expected)
        historical["schema"] = HISTORICAL_SCHEMA
        expected = canonical(historical)
    need(expected == manifest_raw, "BUNDLE_MANIFEST_MISMATCH")
    return doc


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(("/usr/bin/git", "-c", "core.fsmonitor=false", *args),
        cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=20, check=False,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"})
    need(result.returncode == 0, "BUNDLE_GIT_READ_FAILED")
    return result.stdout


def _tracked_bytes(root: Path, source_path: str, head: str) -> bytes:
    need(_git(root, "ls-files", "--error-unmatch", "--", source_path),
         "BUNDLE_SOURCE_NOT_TRACKED:" + source_path)
    raw = _git(root, "show", head + ":" + source_path)
    need(0 < len(raw) <= 1_000_000, "BUNDLE_SOURCE_SIZE_INVALID:" + source_path)
    return raw


def collect_files(root: Path) -> tuple[dict[str, bytes], str, str]:
    root = root.resolve(strict=True)
    need(root.is_dir() and not root.is_symlink(), "BUNDLE_ROOT_INVALID")
    branch = _git(root, "branch", "--show-current").decode("ascii").strip()
    need(branch == SOURCE_BRANCH, "BUNDLE_BRANCH_INVALID")
    head = _git(root, "rev-parse", "HEAD").decode("ascii").strip()
    tree = _git(root, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    need(HEX40.fullmatch(head) and HEX40.fullmatch(tree), "BUNDLE_GIT_ID_INVALID")
    _git(root, "verify-commit", head)
    need(not _git(root, "status", "--porcelain=v1", "--untracked-files=all"),
         "BUNDLE_WORKTREE_DIRTY")
    files = {
        "runtime/ardrec/__init__.py": b"\"\"\"Externally installed ARDREC runtime namespace.\"\"\"\n",
        "runtime/ardrec/coordination/__init__.py": b"\"\"\"Externally installed ARDREC coordination runtime.\"\"\"\n",
    }
    for target, source in SOURCE_MAP.items():
        files[target] = _tracked_bytes(root, source, head)
    need(_git(root, "branch", "--show-current").decode("ascii").strip() == branch and
         _git(root, "rev-parse", "HEAD").decode("ascii").strip() == head and
         _git(root, "rev-parse", "HEAD^{tree}").decode("ascii").strip() == tree and
         not _git(root, "status", "--porcelain=v1", "--untracked-files=all"),
         "BUNDLE_SOURCE_CHANGED_DURING_COLLECTION")
    return files, head, tree


def create_bundle(root: Path, output: Path, *, operator_uid: int,
                  operator_id: str) -> dict:
    need(output.is_absolute() and not output.exists() and not output.is_symlink(),
         "BUNDLE_OUTPUT_EXISTS")
    need(output.parent.is_dir() and not output.parent.is_symlink(), "BUNDLE_OUTPUT_PARENT_INVALID")
    parent_st = output.parent.lstat()
    need(parent_st.st_uid == os.getuid() and stat.S_IMODE(parent_st.st_mode) == 0o700,
         "BUNDLE_OUTPUT_PARENT_NOT_PRIVATE")
    manifest_path = output.with_name("bundle-manifest.json")
    need(not manifest_path.exists() and not manifest_path.is_symlink(),
         "BUNDLE_MANIFEST_OUTPUT_EXISTS")
    files, head, tree = collect_files(root)
    manifest_raw = build_manifest(files, head=head, tree=tree,
                                  operator_uid=operator_uid, operator_id=operator_id)
    entries = {**files, "manifest.json": manifest_raw}
    manifest_fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                          os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(manifest_raw):
            count = os.write(manifest_fd, manifest_raw[offset:])
            need(count > 0, "BUNDLE_MANIFEST_WRITE_SHORT")
            offset += count
        os.fsync(manifest_fd)
    finally:
        os.close(manifest_fd)
    manifest_parent_fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(manifest_parent_fd)
    finally:
        os.close(manifest_parent_fd)
    tmp = output.with_name("." + output.name + ".pending")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_STORED) as archive:
            for name, raw in sorted(entries.items()):
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.compress_type = zipfile.ZIP_STORED
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                archive.writestr(info, raw)
        verify_archive(tmp)
        dfd = os.open(tmp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        os.link(tmp, output, follow_symlinks=False)
        os.unlink(tmp)
        pfd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(pfd)
        finally:
            os.close(pfd)
    except BaseException:
        # Keep the pending artifact for forensic inspection.
        raise
    return {"status": "R189_F4_BUNDLE_CREATED", "path": str(output),
            "bundle_zip_sha256": sha(output.read_bytes()),
            "manifest_sha256": sha(manifest_raw), "manifest_path": str(manifest_path),
            "head": head, "tree": tree, "files": len(files), "b4_sha256": crypto.B4_SHA,
            "b9_sha256": crypto.B9_SHA, "candidate_only": True,
            "network_traffic_authorized": False, "p8": "NO-GO"}


def read_archive(path: Path) -> tuple[bytes, dict[str, bytes]]:
    need(path.is_absolute() and path.is_file() and not path.is_symlink(), "BUNDLE_ARCHIVE_PATH_INVALID")
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 4_000_000, "BUNDLE_ARCHIVE_FILE_INVALID")
    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        names = [x.filename for x in infos]
        need(len(names) == len(set(names)), "BUNDLE_ARCHIVE_DUPLICATE_ENTRY")
        need(set(names) == set(FILES) | {"manifest.json"}, "BUNDLE_ARCHIVE_SCOPE_INVALID")
        need(archive.testzip() is None, "BUNDLE_ARCHIVE_CRC_INVALID")
        files = {}
        for item in infos:
            parts = Path(item.filename).parts
            mode = item.external_attr >> 16
            need(parts and all(x not in ("", ".", "..") for x in parts) and
                 "\\" not in item.filename and stat.S_ISREG(mode) and
                 item.file_size <= 1_000_000, "BUNDLE_ARCHIVE_ENTRY_UNSAFE")
            files[item.filename] = archive.read(item)
    manifest_raw = files.pop("manifest.json")
    verify_manifest(manifest_raw, files)
    return manifest_raw, files


def verify_archive(path: Path) -> dict:
    manifest_raw, files = read_archive(path)
    return {"manifest_sha256": sha(manifest_raw), "files": len(files),
            "bundle_zip_sha256": sha(path.read_bytes())}


def main(argv=None) -> int:
    import argparse
    import sys
    parser = argparse.ArgumentParser(description="ARDREC R189-F4 / bundle DEV monousuario")
    sub = parser.add_subparsers(dest="action", required=True)
    build = sub.add_parser("construir")
    build.add_argument("--root", type=Path, default=Path.cwd())
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--operator-uid", type=int, required=True)
    build.add_argument("--operator-id", required=True)
    verify = sub.add_parser("verificar")
    verify.add_argument("--bundle", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = (create_bundle(args.root, args.output, operator_uid=args.operator_uid,
                                operator_id=args.operator_id)
                  if args.action == "construir" else verify_archive(args.bundle))
        sys.stdout.buffer.write(canonical(result))
        return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        print("R189_F4_BUNDLE_STOP=" + (str(exc) if isinstance(exc, Refusal) else type(exc).__name__), file=sys.stderr)
        print("P8=NO-GO", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
