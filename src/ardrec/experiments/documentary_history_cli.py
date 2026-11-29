"""Local read-only documentary history export; no experimental admission."""
import argparse
import os
from pathlib import Path
from ardrec.experiments import documentary_history as history
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r414_reviewed_risk as risk

SCHEMA = 'ARDREC-R445-HISTORY-EXPORT-v1'
FILES = {'historial.json', 'trayectorias.csv', 'receipt.json'}
LIMIT = 16 * 1024 * 1024


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def _receipt(report, raw, csv, exclusion_pin):
    return inv.seal(dict(schema=SCHEMA, scope='DOCUMENTARY_HISTORY_ONLY',
        session_sha256=report['session_sha256'], material_sha256=report['material_sha256'],
        exclusions_sha256=exclusion_pin, history_sha256=report['sha256'],
        json_sha256=inv.sha(raw), csv_sha256=inv.sha(csv),
        generation_count=report['generation_count'], unit_count=54,
        row_count=len(report['trajectory']), confirmed_rf=None,
        a9='NOT_PUBLISHED', p8='NO-GO', new_observations=0))


def verify_export(directory, expected_receipt):
    """Verify a retained export against a separately retained receipt pin."""
    risk.pin(expected_receipt)
    directory = durable.private_dir(directory)
    inv.need({p.name for p in directory.iterdir()} == FILES, 'EXPORT_FILE_SET')
    receipt = durable.decode(inv.read(directory/'receipt.json', 65536))
    inv.verify_seal(receipt, expected_receipt)
    risk.pin(receipt['exclusions_sha256'])
    raw = inv.read(directory/'historial.json', LIMIT)
    csv = inv.read(directory/'trayectorias.csv', LIMIT)
    report = durable.decode(raw)
    inv.verify_seal(report, receipt['history_sha256'])
    inv.need(csv == history.csv_bytes(report, receipt['history_sha256']), 'EXPORT_CSV_REPLAY')
    inv.need(receipt == _receipt(report, raw, csv, receipt['exclusions_sha256']), 'EXPORT_BINDING')
    return receipt


def export(session, material_path, material_pin, expected_head, exclusion_pin, destination):
    """Export exactly one independently pinned session, with no source writes."""
    for pin in (material_pin, expected_head, exclusion_pin):
        risk.pin(pin)
    session = durable.private_dir(Path(session))
    material_path = Path(material_path)
    material = durable.decode(inv.read(material_path, LIMIT))
    inv.verify_seal(material, material_pin)
    destination = Path(destination)
    durable.private_dir(destination.parent)
    inv.need(destination.is_absolute() and destination.resolve() == destination
             and not destination.is_relative_to(session)
             and not destination.is_relative_to(material_path.parent), 'EXPORT_DESTINATION')
    db = session/'session.sqlite3'
    before = inv.sha(inv.read(db, 64*1024*1024))
    with durable.Session(session, material, material_pin, excluded=None, read_only=True) as store:
        inv.need(inv.sha(inv.canonical(sorted(store.excluded))) == exclusion_pin, 'EXCLUSION_PIN')
        report = history.build(store, expected_head)
    inv.need(inv.sha(inv.read(db, 64*1024*1024)) == before, 'SESSION_CHANGED')
    raw = inv.canonical(report)
    csv = history.csv_bytes(report, report['sha256'])
    inv.need(0 < len(raw) <= LIMIT and 0 < len(csv) <= LIMIT, 'EXPORT_LIMIT')
    receipt = _receipt(report, raw, csv, exclusion_pin)
    destination.mkdir(mode=0o700, exist_ok=False)
    _write(destination/'historial.json', raw)
    _write(destination/'trayectorias.csv', csv)
    _write(destination/'receipt.json', inv.canonical(receipt))
    _sync_dir(destination)
    _sync_dir(destination.parent)
    inv.need(verify_export(destination, receipt['sha256']) == receipt, 'EXPORT_REPLAY')
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('export', allow_abbrev=False)
    for arg in ('session', 'material-report', 'destination'):
        p.add_argument('--'+arg, type=Path, required=True)
    for arg in ('material-sha256', 'session-sha256', 'exclusions-sha256'):
        p.add_argument('--'+arg, required=True)
    p = sub.add_parser('verify', allow_abbrev=False)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--receipt-sha256', required=True)
    a = parser.parse_args(argv)
    if a.action == 'export':
        r = export(a.session, a.material_report, a.material_sha256, a.session_sha256,
                   a.exclusions_sha256, a.destination)
        print('EXPORT_DIRECTORY='+str(a.destination))
    else:
        r = verify_export(a.directory, a.receipt_sha256)
    print('HISTORY_EXPORT=PASS')
    for field in ('generation_count', 'unit_count', 'row_count', 'session_sha256', 'history_sha256', 'sha256'):
        print(('RECEIPT_SHA256' if field == 'sha256' else field.upper())+'='+str(r[field]))
    print('A9=NOT_PUBLISHED\nP8=NO-GO\nNEW_OBSERVATIONS=0')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
