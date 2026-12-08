"""AL-07 local trusted-parent reconciliation only; never creates an attempt.

The caller supplies independent expected HEAD and executable digest. The local
parent owns the process lifecycle; no peer-supplied policy or remote authority.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import tempfile
import time

from ardrec import clock_archive, clock_review, protocol_rejection_archive
from ardrec.frozen_reconciliation import FrozenReconciliation
from ardrec.live_peer import (LivePeerGuard, SCHEMA, canonical, digest, measure_process,
                              _exe_hash, pin)
from ardrec.peer_identity import PeerIdentity, authenticate_peer
from ardrec.messages import decode_message
from ardrec.reconciliation import inspect_recovery, advance_invocation_recovery
from ardrec.reconciliation_transport import exchange_verified_query


class SupervisionError(ValueError):
    pass


@dataclass(frozen=True)
class SupervisedResult:
    decision: object
    worker_exit_ok: bool
    timing_review: clock_review.ClockReview | None = None
    timing_status: str = 'ND'
    timing_receipt: bytes = b''
    timing_archive_reference: str | None = None
    timing_archive_status: str = 'NOT_CONFIGURED'


def need(ok, code):
    if not ok:
        raise SupervisionError('al07_supervisor_' + code)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    need(remaining > 0, 'deadline')
    return remaining


def _ready(child, deadline):
    raw = bytearray()
    fd = child.stdout.fileno()
    while len(raw) < 64:
        readable, _, _ = select.select([fd], [], [], _remaining(deadline))
        need(bool(readable), 'ready_timeout')
        byte = os.read(fd, 1)
        need(bool(byte), 'worker_early_exit')
        if byte == b'\n':
            break
        raw.extend(byte)
    match = re.fullmatch(rb'READY ([0-9]{1,10})', raw)
    need(match is not None, 'ready_schema')
    remote_fd = int(match.group(1))
    need(remote_fd >= 3 and remote_fd < 2**31, 'ready_fd')
    return remote_fd


def _journal_head_pin(path):
    fd = os.open(path/'HEAD', os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 256 and
             st.st_uid == os.geteuid() and not st.st_mode & 0o022, 'journal_head_file')
        raw = os.read(fd, 257)
        after = os.fstat(fd)
        need(len(raw) == st.st_size and (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'journal_head_changed')
        return digest(raw)
    finally:
        os.close(fd)


def reconcile(store, *, worker_path, expected_worker_sha256, journal_path,
              expected_head, expected_journal_head_sha256, timeout=10, timing_archive=None, rejection_archive=None, _binding=None):
    """One bounded local child and one existing durable consultation.

    Worker is a reviewed reconciliation-only binary, never a general launcher.
    The technical HEAD pin must be independently supplied; it is not freshness proof.
    No new query, execution request, technical report or A9 publication is created.
    A teardown failure after durable completion is reported separately, not as rollback.
    """
    need(timing_archive is None or type(timing_archive) is clock_archive.ClockArchive, 'timing_archive_type')
    need(rejection_archive is None or type(rejection_archive) is protocol_rejection_archive.ProtocolRejectionArchive, 'rejection_archive_type')
    pin(expected_worker_sha256); pin(expected_head); pin(expected_journal_head_sha256)
    need(type(timeout) is int and 1 <= timeout <= 20, 'timeout')
    need(os.getuid() == os.geteuid() and os.getgid() == os.getegid(), 'single_user')
    need(store.head_sha256 == expected_head, 'head')
    current = inspect_recovery(store)
    if current.action == 'BUDGET_EXHAUSTED':
        # Local durable termination: no peer, path, worker or external fact needed.
        ended = advance_invocation_recovery(store)
        need(ended.action == 'INVOCATION_ENDED', 'a10_termination')
        return SupervisedResult(ended, False, timing_status='NOT_STARTED_A10_TERMINATED')
    need(current.action == 'QUERY_INCOMPLETE' and current.open_query is not None, 'query_required')
    query = current.open_query
    q = decode_message(query)
    need(q['message_type'] == 'attempt_status_request' and q['simulation'] is False, 'query_type')
    attempts = [a for a in store.state.attempts if a.identity['attempt_id'] == q['attempt_id']]
    need(len(attempts) == 1, 'attempt_identity')
    req = attempts[0].request
    if _binding is not None:
        need(type(_binding) is FrozenReconciliation, 'binding_type')
        _binding.begin(store, query, worker_sha256=expected_worker_sha256, technical_head=expected_journal_head_sha256)
    journal_path = Path(journal_path).absolute()
    need(_journal_head_pin(journal_path) == expected_journal_head_sha256, 'journal_head')
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    deadline = time.monotonic() + timeout
    # Pin exact opened executable, not a mutable pathname. No shell or inherited loader env.
    path = Path(worker_path)
    need(path.is_absolute(), 'worker_path')
    executable = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    child = None
    parent_executable = None
    pidfd = None
    connection = None
    try:
        st = os.fstat(executable)
        need(stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111) and
             not st.st_mode & 0o6022 and st.st_uid in (0, os.geteuid()), 'worker_permissions')
        opened = Path('/proc/self/fd') / str(executable)
        need(_exe_hash(opened) == expected_worker_sha256, 'worker_digest')
        with tempfile.TemporaryDirectory(prefix='ardrec-al07-') as directory:
            socket_path = str(Path(directory) / 'peer.sock')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(socket_path)
                os.chmod(socket_path, 0o600)
                listener.listen(1)
                response_id = 'AL07-' + digest(query)[:40]
                utc = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                parent = measure_process(os.getpid(), listener.fileno())
                parent_executable = os.open('/proc/self/exe', os.O_RDONLY | os.O_CLOEXEC)
                need(_exe_hash(Path('/proc/self/fd') / str(parent_executable)) == parent['executable_sha256'], 'parent_executable')
                parent_policy = canonical(parent)
                if _binding is not None:
                    _binding.check(store, query, worker_sha256=expected_worker_sha256, technical_head=expected_journal_head_sha256)
                child = subprocess.Popen([str(path), str(journal_path), socket_path,
                    str(os.getpid()), str(os.geteuid()), str(os.getegid()), response_id, utc,
                    str(timeout*1000), parent_policy.decode('ascii'), digest(parent_policy),
                    digest(query), expected_journal_head_sha256, str(parent_executable)],
                    executable=str(opened), pass_fds=(executable,parent_executable),
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    env={'LANG':'C','LC_ALL':'C'}, cwd=directory, bufsize=0)
                pidfd = os.pidfd_open(child.pid, 0)
                listener.settimeout(_remaining(deadline))
                connection, _ = listener.accept()
                authenticate_peer(connection, PeerIdentity(child.pid, os.geteuid(), os.getegid()))
                remote_fd = _ready(child, deadline)
                measured = measure_process(child.pid, remote_fd)
                need(measured['executable_sha256'] == expected_worker_sha256, 'running_digest')
                # Same inode as the file descriptor pinned before spawning.
                running = Path(f'/proc/{child.pid}/exe').stat()
                need((running.st_dev, running.st_ino) == (st.st_dev, st.st_ino), 'running_inode')
                local = os.fstat(connection.fileno())
                issued = time.monotonic_ns()
                policy = {'schema': SCHEMA, **measured, 'local_socket':[local.st_dev, local.st_ino],
                          'issued_ns':issued, 'expires_ns':int(deadline*1_000_000_000),
                          'record_id':store.state.confirmed.record_id, 'execution_id':store.state.execution_id,
                          'configuration_sha256':store.state.confirmed.configuration_sha256,
                          'head_sha256':expected_head, 'request_sha256':digest(req), 'query_sha256':digest(query)}
                with LivePeerGuard(connection, policy=policy, expected_policy_sha256=digest(canonical(policy)),
                                   trusted_pidfd=pidfd, local_snapshot=parent) as guard:
                    decision = exchange_verified_query(store, connection, live_peer=guard, timeout=_remaining(deadline),
                        rejection_archive=rejection_archive, technical_head_before=expected_journal_head_sha256, binding=_binding)
                # The durable decision already exists. Do not imply rollback if the child fails here.
                try:
                    child.stdin.write(b'K'); child.stdin.close()
                    exit_ok = child.wait(timeout=3) == 0
                except (OSError, subprocess.TimeoutExpired):
                    exit_ok = False
                # Timing is auxiliary, not a rollback of a durable decision.
                raw_receipt = b''
                measurement = None
                status = 'WORKER_EXIT_UNCONFIRMED'
                capture = 'WORKER_UNCONFIRMED'
                if exit_ok:
                    try:
                        raw_receipt = child.stdout.read(clock_archive.CAPTURE_LIMIT)
                        capture = 'PREFIX_LIMIT' if len(raw_receipt) == clock_archive.CAPTURE_LIMIT else 'COMPLETE'
                    except OSError:
                        capture = 'READ_FAILED'
                latest = time.monotonic_ns()
                if exit_ok:
                    try:
                        measurement = clock_review.review(raw_receipt, expected_pid=child.pid,
                            expected_query_sha256=digest(query), expected_boot_id=boot_id,
                            earliest_monotonic_ns=issued, latest_monotonic_ns=latest)
                        status = 'RECONCILIATION_CLOCK_REVIEWED'
                    except (OSError, ValueError, TypeError, RecursionError):
                        status = 'CLOCK_RECEIPT_REJECTED'
                archive_ref = None
                archive_status = 'NOT_CONFIGURED'
                if timing_archive is not None:
                    context = {'record_id':q['record_id'], 'execution_id':q['execution_id'],
                        'attempt_id':q['attempt_id'], 'query_id':q['message_id'],
                        'configuration_sha256':store.state.confirmed.configuration_sha256,
                        'request_sha256':digest(req), 'query_sha256':digest(query),
                        'analytical_head_before':expected_head, 'analytical_head_after':store.head_sha256,
                        'technical_head_before':expected_journal_head_sha256,
                        'worker_sha256':expected_worker_sha256, 'pid':child.pid, 'boot_id':boot_id,
                        'earliest_ns':issued, 'latest_ns':latest}
                    try:
                        checkpoint = None if _binding is None else _binding.retained_material_checkpoint()
                        if checkpoint is None:
                            archive_ref = timing_archive.record(raw_receipt, context=context, capture=capture)
                        else:
                            receipt = store.reconciliation_receipt(digest(query))
                            need(receipt['head_before']==expected_head and receipt['head_after']==store.head_sha256,
                                 'material_reply_head')
                            material_binding = {**checkpoint,'peer_policy':policy,
                                'peer_policy_sha256':digest(canonical(policy)),
                                'response_sha256':receipt['response_sha256'],'result_sha256':receipt['result_sha256']}
                            archive_ref = timing_archive.record(raw_receipt, context=context, capture=capture,
                                                               material_binding=material_binding)
                        archive_status = 'PERSISTED'
                    except (OSError, ValueError, TypeError, RecursionError):
                        # The durable decision already exists. Retention failure is separate.
                        archive_status = 'RETENTION_FAILED'
                # The clock archive binds the reply HEAD, not the later A10 finish.
                # A crash between the reply and finish is handled on re-entry.
                if decision.action == 'BUDGET_EXHAUSTED':
                    decision = advance_invocation_recovery(store)
                    need(decision.action == 'INVOCATION_ENDED', 'a10_termination')
                return SupervisedResult(decision, exit_ok, measurement, status, raw_receipt,
                                        archive_ref, archive_status)
    finally:
        if connection is not None:
            connection.close()
        if child is not None:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            child.stdin.close(); child.stdout.close()
        if pidfd is not None:
            os.close(pidfd)
        if parent_executable is not None:
            os.close(parent_executable)
        os.close(executable)


def reconcile_bound(store, *, binding, **kwargs):
    """Strict frozen-context entry for an already durable query; no dispatch."""
    need(type(binding) is FrozenReconciliation and '_binding' not in kwargs, 'binding_required')
    return reconcile(store, _binding=binding, **kwargs)
