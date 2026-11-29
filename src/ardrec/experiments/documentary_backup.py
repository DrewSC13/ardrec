"""Private, independently pinned documentary session backup/restore; not operational A9."""
from pathlib import Path
import os
import sqlite3
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable

SCHEMA = 'ARDREC-R437-DOCUMENTARY-BACKUP-v1'
MAX_DB = 64 * 1024 * 1024


def _db_digest(directory):
    return inv.sha(inv.read(directory / 'session.sqlite3', MAX_DB))


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_receipt(path, raw):
    """Create a private receipt independently of permissive ambient umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def _receipt(store, state, db_pin, kind):
    return inv.seal(dict(schema=SCHEMA, kind=kind, scope='DOCUMENTARY_ONLY',
        material_sha256=store.material_pin, session_sha256=state['sha256'],
        generation=state['generation'], exclusions_sha256=inv.sha(inv.canonical(sorted(store.excluded))),
        database_sha256=db_pin, a9='NOT_PUBLISHED', p8='NO-GO', new_observations=0))


def verify(directory, material, material_pin, expected_head, expected_receipt, *, excluded, math=None):
    """An independently retained receipt/head is required; no discovery of a latest head."""
    inv.need(excluded is not None, 'EXPLICIT_EXCLUSIONS_REQUIRED')
    inv.need(type(expected_head) is str and len(expected_head)==64, 'EXPECTED_HEAD_REQUIRED')
    directory = durable.private_dir(directory)
    inv.need({p.name for p in directory.iterdir()} == {'session.sqlite3','receipt.json'}, 'BACKUP_FILE_SET')
    receipt = durable.decode(inv.read(directory/'receipt.json', 65536))
    inv.verify_seal(receipt, expected_receipt)
    inv.need(receipt['kind'] in ('BACKUP','RESTORE'), 'BACKUP_KIND')
    before = _db_digest(directory)
    inv.need(receipt['database_sha256'] == before, 'BACKUP_DATABASE_PIN')
    with durable.Session(directory, material, material_pin, excluded=excluded, math=math, read_only=True) as store:
        state = store.status(expected_head)
        inv.need(receipt == _receipt(store,state,before,receipt['kind']), 'BACKUP_BINDING')
    inv.need(_db_digest(directory) == before, 'BACKUP_CHANGED')
    return receipt


def _copy(store, expected_head, destination, kind):
    inv.need(store.read_only is True, 'READ_ONLY_SOURCE_REQUIRED')
    inv.need(type(expected_head) is str and len(expected_head)==64, 'EXPECTED_HEAD_REQUIRED')
    destination = Path(destination)
    durable.private_dir(destination.parent)
    inv.need(destination.is_absolute() and destination.resolve() == destination
             and not destination.is_relative_to(store.directory), 'DESTINATION_PATH')
    before = _db_digest(store.directory)
    state = store.status(expected_head)
    destination.mkdir(mode=0o700, exist_ok=False)
    target = destination/'session.sqlite3'
    fd = os.open(target, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    os.close(fd)
    connection = sqlite3.connect(target, isolation_level=None, timeout=5)
    try:
        connection.execute('PRAGMA synchronous=FULL')
        # Fail rather than retry indefinitely on a concurrent writer.
        calls = 0
        def progress(status, remaining, total):
            nonlocal calls
            calls += 1
            inv.need(calls <= 4096 and status not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED), 'SOURCE_BUSY')
        store.db.backup(connection, pages=64, progress=progress, sleep=0)
    finally:
        connection.close()
    _sync(target)
    inv.need(store.status(expected_head)==state and _db_digest(store.directory)==before, 'SOURCE_CHANGED')
    with durable.Session(destination, store.material, store.material_pin, excluded=store.excluded,
                         math=store.math, read_only=True) as clone:
        inv.need(clone.status(expected_head)==state, 'COPY_REPLAY_MISMATCH')
    pin = _db_digest(destination)
    receipt = _receipt(store,state,pin,kind)
    _write_receipt(destination/'receipt.json', inv.canonical(receipt))
    _sync(destination); _sync(destination.parent)
    inv.need(verify(destination,store.material,store.material_pin,expected_head,receipt['sha256'],
                    excluded=store.excluded,math=store.math)==receipt,'COPY_VERIFY')
    return receipt


def backup(store, expected_head, destination):
    """Create a verified snapshot at a new path only. Keep the returned pin separately."""
    return _copy(store, expected_head, destination, 'BACKUP')


def restore(directory, material, material_pin, expected_head, expected_receipt, destination, *, excluded, math=None):
    """Restore to a new directory only; reject stale or altered backup."""
    receipt = verify(directory,material,material_pin,expected_head,expected_receipt,excluded=excluded,math=math)
    with durable.Session(directory,material,material_pin,excluded=excluded,math=math,read_only=True) as store:
        inv.need(_db_digest(store.directory)==receipt['database_sha256'], 'BACKUP_CHANGED')
        result = _copy(store,expected_head,destination,'RESTORE')
        inv.need(_db_digest(store.directory)==receipt['database_sha256'], 'BACKUP_CHANGED')
    return result
