"""R383: review sealed R382 DEV profile receipts; no operational admission."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.experiments.reference_supports import read_file
from ardrec.stopping.development_stop import preview_stop, verify_stop

import json

SCHEMA = 'ARDREC-R383-DEV-PROFILE-REPLAY-v1'
SOURCE_SCHEMA = 'ARDREC-R382-DEV-PROFILE-CONSOLIDATION-v1'
SCOPE = 'DEV_SYNTHETIC_AUTHENTICATED_READ_ONLY'
LIMIT = 262144
PROFILES = {
    'ssh': ('R381-D-', 'r381d-report.json', 'ARDREC-R381D-GUEST-RECEIPT-v1',
            'SSH_PUBLICKEY_SFTP_READ', 'ARDREC R381D SSH SFTP READ ONLY FIXTURE\n', 11),
    'ftp': ('R381-D-', 'r381d-report.json', 'ARDREC-R381D-GUEST-RECEIPT-v1',
            'FTP_TLS_DOWNLOAD', 'ARDREC R381D FTPS READ ONLY FIXTURE\n', 11),
    'smb': ('R381-E-SMB-', 'r381e-report.json', 'ARDREC-R381E-GUEST-RECEIPT-v1',
            'SMB_READ_ONLY_DOWNLOAD', 'ARDREC R381E SMB READ ONLY FIXTURE\n', 17),
}
COMMON = {'QEMU_NO_NIC_LOOPBACK_ONLY', 'HISTORICAL_SERVICES_INACTIVE',
          'TEST_SERVICES_STOPPED', 'TEST_SERVICE_LISTENER_CLOSED',
          'TEMPORARY_SECRET_WORKSPACE_REMOVED'}
REQUIRED = {
    'ssh': COMMON | {'SSH_CONFIG_SYNTAX', 'SSH_EFFECTIVE_POLICY', 'SSH_LOOPBACK_BIND',
                     'SSH_PUBLICKEY_SFTP_READ', 'TEMP_ACCOUNT_DELETE_ardrec_r381d_ssh',
                     'TEMP_USER_REMOVAL_ardrec_r381d_ssh'},
    'ftp': COMMON | {'FTP_CERTIFICATE_IDENTITY', 'FTP_LOOPBACK_BIND',
                     'FTP_EXPLICIT_TLS_AUTH_AND_LIST', 'FTP_TLS_DOWNLOAD',
                     'TEMP_ACCOUNT_DELETE_ardrec_r381d_ftp', 'TEMP_USER_REMOVAL_ardrec_r381d_ftp'},
    'smb': COMMON | {'SMB_RPC_RUNTIME_DIRECTORY', 'SMB_CONFIG_AND_SECURITY_POLICY',
                     'SMB_LOOPBACK_BIND', 'SMB3_SESSION_SIGNING_VERIFIED',
                     'SMB3_SESSION_ENCRYPTION_VERIFIED', 'SMB3_DIALECT_VERIFIED',
                     'SMB3_ENCRYPTED_AUTH_AND_LIST', 'SMB_READ_ONLY_DOWNLOAD',
                     'SMB_PASSDB_REMOVAL_ardrec_r381e_smb',
                     'TEMP_ACCOUNT_DELETE_ardrec_r381e_smb',
                     'TEMP_USER_REMOVAL_ardrec_r381e_smb', 'SANITIZED_SUPPORT_LOG_ARCHIVE'},
}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def pin(value):
    need(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None,
         'PIN_INVALID')
    return value


def sealed(doc, expected):
    need(type(doc) is dict and doc.get('sha256') == pin(expected)
         and digest({k: v for k, v in doc.items() if k != 'sha256'}) == expected,
         'SEAL_MISMATCH')


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'JSON_DUPLICATE_KEY')
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('JSON_CONSTANT')))


def private_directory(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path,
         'DIRECTORY_NOT_CANONICAL')
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
         and stat.S_IMODE(info.st_mode) == 0o700, 'DIRECTORY_NOT_PRIVATE')
    return path


def manifest(root):
    data = read_file(root / 'SHA256SUMS', LIMIT)
    entries = {}
    for line in data.decode('ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        need(match is not None, 'MANIFEST_LINE_INVALID')
        value, name = match.groups()
        p = Path(name)
        need(not p.is_absolute() and '..' not in p.parts and name not in entries,
             'MANIFEST_PATH_INVALID')
        entries[name] = value
    return entries


def document(root, entries, name):
    path = root / name
    need(path.resolve(strict=True) == path and path.is_relative_to(root),
         'DOCUMENT_PATH_INVALID')
    raw = read_file(path, LIMIT)
    need(hashlib.sha256(raw).hexdigest() == entries.get(name), 'DOCUMENT_HASH_MISMATCH')
    return parse(raw)


def validate_source(source, expected):
    sealed(source, expected)
    need(source['schema'] == SOURCE_SCHEMA and source['increment'] == 'R382'
         and source['status'] == 'PASS' and source['profiles_passed'] == 3
         and source['profiles_required'] == 3 and source['selected_successful_checks'] == 39
         and source['source_images_preserved_as_reported'] == 18
         and source['r381d_overlays_verified'] == 3
         and source['r381e_successful_overlay_verified'] == 1
         and source['new_physical_executions'] == 0 and source['repository_mutations'] == 0
         and source['formal_pilots_admitted'] == 0 and source['experimental_admitted'] == 0
         and source['negative_tests_accredited'] is False
         and source['full_family_coverage_accredited'] is False
         and source['native_algorithm_integration_accredited'] is False
         and source['a6'] == 'ND' and source['a9'] == 'NOT_PUBLISHED'
         and source['p8'] == 'NO-GO', 'SOURCE_SCOPE_INVALID')
    rows = source['profiles']
    need(type(rows) is list and len(rows) == 3 and
         {row['protocol'] for row in rows} == set(PROFILES), 'PROFILE_SET_INVALID')
    return {row['protocol']: row for row in rows}


def review_profile(row, receipt, original):
    proto = row['protocol']
    prefix, filename, schema, read_check, fixture, count = PROFILES[proto]
    sealed(receipt, row['receipt_seal'])
    sealed(original, row['source_report_seal'])
    pin(row['overlay_sha256'])
    need(row['status'] == 'PASS' and row['scope'] == SCOPE
         and row['checks_passed'] == count and row['checks_recorded'] == count
         and row['guest_orderly_shutdown'] is True and row['reexecuted'] is False,
         'PROFILE_SCOPE_INVALID')
    need(receipt['schema'] == schema and receipt['protocol'] == proto
         and receipt['status'] == 'PASS' and receipt['failures'] == []
         and receipt['services_stopped'] is True
         and receipt['physical_secret_erasure_accredited'] is False,
         'RECEIPT_SCOPE_INVALID')
    source_schema = ('ARDREC-R381E-DEV-SMB-READ-ONLY-v1' if proto == 'smb'
                     else 'ARDREC-R381D-DEV-READ-ONLY-v1')
    need(original['schema'] == source_schema
         and original['status'] == ('PASS' if proto == 'smb' else 'FAIL')
         and original['p8'] == 'NO-GO' and original['a6'] == 'ND'
         and original['a9'] == 'NOT_PUBLISHED'
         and original['experimental_admitted'] == 0
         and original['formal_pilots_admitted'] == 0,
         'ORIGINAL_REPORT_SCOPE_INVALID')
    matches = [x for x in original['results'] if x['protocol'] == proto]
    need(len(matches) == 1, 'ORIGINAL_PROFILE_NOT_UNIQUE')
    source_row = matches[0]
    need(source_row['receipt_sha256'] == row['receipt_seal']
         and source_row['overlay_sha256'] == row['overlay_sha256']
         and source_row['read_only_profile_passed'] is True
         and source_row['guest_orderly_shutdown'] is True
         and source_row['guest_receipt_present'] is True
         and source_row['checks_passed'] == count and source_row['checks_recorded'] == count,
         'ORIGINAL_PROFILE_BINDING_INVALID')
    tests = receipt['tests']
    need(type(tests) is list and len(tests) == count
         and {x['name'] for x in tests} == REQUIRED[proto]
         and all(x['passed'] is True for x in tests), 'CHECK_INVENTORY_INVALID')
    expected_hash = hashlib.sha256(fixture.encode('ascii')).hexdigest()
    check = next(x for x in tests if x['name'] == read_check)
    need(check['detail'] == 'fixture_sha256=' + expected_hash, 'FIXTURE_DIGEST_MISMATCH')
    crypto = None
    if proto == 'smb':
        need(receipt['writes_attempted'] is False and row['configuration_checks'] == 23,
             'SMB_SCOPE_INVALID')
        session = receipt['session_evidence']
        crypto = {'dialect': session['session_dialect'], 'signing': session['session_signing'],
                  'encryption': session['share_encryption']}
        need(crypto == row['session_crypto'] and session == source_row['session_evidence'],
             'SMB_SESSION_BINDING_INVALID')
        need(crypto['dialect'] in ('SMB3_00', 'SMB3_02', 'SMB3_10', 'SMB3_11')
             and crypto['signing']['degree'] == 'full' and bool(crypto['signing']['cipher'])
             and crypto['encryption']['degree'] == 'full' and bool(crypto['encryption']['cipher']),
             'SMB_CRYPTO_INVALID')
    stop = preview_stop(a6_classification='ND', accredited=False, vm_checked=False,
                        operational_dispatch=False, source_sha256=receipt['sha256'])
    need(verify_stop(stop), 'NATIVE_A8_REPLAY_INVALID')
    return {'protocol': proto, 'source_report_seal': original['sha256'],
            'receipt_seal': receipt['sha256'], 'overlay_sha256': row['overlay_sha256'],
            'checks_reviewed': count, 'read_check': read_check,
            'fixture_digest_reported': expected_hash,
            'fixture_reference_bytes': len(fixture.encode('ascii')),
            'receipt_reports_read_match': True, 'download_bytes_independently_verified': False,
            'session_crypto': crypto, 'native_a8': stop,
            'native_a5_attempt_created': False, 'family_id': None, 'a6': 'ND',
            'confirmed_rf': None, 'a9': 'NOT_PUBLISHED'}


def evaluate(root, expected):
    need(os.geteuid() != 0, 'ROOT_FORBIDDEN')
    root = private_directory(root)
    need(root.name.startswith('R382-DEV-CONSOLIDATED-'), 'R382_DIRECTORY_REQUIRED')
    source = document(root, manifest(root), 'r382-report.json')
    profiles = validate_source(source, expected)
    results = []
    for proto, (prefix, filename, *_rest) in PROFILES.items():
        row = profiles[proto]
        original_root = private_directory(Path(row['source_expedient']))
        need(original_root.parent == root.parent and original_root.name.startswith(prefix),
             'ORIGINAL_EXPEDIENT_SCOPE_INVALID')
        entries = manifest(original_root)
        original = document(original_root, entries, filename)
        need(original['source_head'] == source['source_head']
             and original['source_tree'] == source['source_tree'], 'CODE_BINDING_MISMATCH')
        receipt = document(original_root, entries, proto + '/receipt.json')
        need(entries.get(proto + '/functional.qcow2') == row['overlay_sha256'],
             'OVERLAY_MANIFEST_BINDING_INVALID')
        results.append(review_profile(row, receipt, original))
    report = {'schema': SCHEMA, 'scope': 'NATIVE_DEV_RECEIPT_REVIEW_ONLY',
              'source_sha256': expected, 'source_head': source['source_head'],
              'source_tree': source['source_tree'], 'rows': results,
              'receipt_reads_reviewed': len(results),
              'checks_reviewed': sum(x['checks_reviewed'] for x in results),
              'native_a8_replays': len(results), 'raw_downloads_reverified': 0,
              'overlays_rehashed_in_r383': 0, 'operational_dispatch': False,
              'native_a5_attempts_created': 0, 'native_a9_publications': 0,
              'confirmed_rf': None, 'a6': 'ND', 'a9': 'NOT_PUBLISHED',
              'formal_pilots_admitted': 0, 'experimental_admitted': 0,
              'p7': 'DRAFT_NOT_FROZEN', 'p8': 'NO-GO'}
    report['sha256'] = digest(report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description='R383 / DEV receipt review and native A8 replay')
    parser.add_argument('--expediente', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args(argv)
    try:
        report = evaluate(args.expediente, args.sha256)
        need(report == evaluate(args.expediente, args.sha256), 'REPLAY_MISMATCH')
        sys.stdout.buffer.write(canonical(report) + b'\n')
        return 0
    except (ValueError, OSError, TypeError, KeyError) as exc:
        print('R383_REJECTED=' + type(exc).__name__ + ':' + str(exc)[:120], file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
