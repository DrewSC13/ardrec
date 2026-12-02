"""A6 fixture-only semantic comparisons over original receipt-bound role bytes.

Expected values are pinned separately from captured data. A comparison is not
physical truth, a freshness proof, or authority to publish or dispatch.
"""
from copy import deepcopy
import json

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint
from ardrec.coordination import native_receipt_material as receipts
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_family_review as family
from ardrec.evidence import native_support_integrity as material

SCHEMA = 'ardrec-al06-family-fixture-review-1'
PLAN = SCHEMA + '-plan'
ROLE = SCHEMA + '-role'
SCOPE = 'SYNTHETIC_SOFTWARE_FIXTURE_ONLY'
TRUTH = {'VERDADERO', 'FALSO', 'ND'}
OUTCOMES = {'OBSERVADO_POSITIVO', 'OBSERVADO_NEGATIVO', 'INCONCLUSO', 'INCIDENCIA'}
ROLE_FIELDS = {'schema', 'scope', 'attempt_id', 'request_sha256', 'derived_case_id',
               'family_id', 'variant', 'role', 'observed'}
ROW_FIELDS = {'attempt_id', 'family_id', 'variant', 'expected_role_values',
              'preconditions', 'cleanup', 'outcome'}
MAX_ROLE_BYTES = 4096


def need(ok, code):
    if not ok:
        raise ValueError('AL06_FAMILY_MATERIAL_' + code)


def scalar(value):
    return (type(value) is bool or (type(value) is int and -2**31 <= value < 2**31)
            or (type(value) is str and 0 < len(value) <= 256 and value.isascii()
                and all(32 <= ord(c) <= 126 for c in value)))


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def compare_role(raw, native, plan, spec):
    """Decode the fixed fixture format, not arbitrary protocol/tool output."""
    if len(raw) > MAX_ROLE_BYTES:
        return None
    try:
        obj = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        return None
    if type(obj) is not dict or obj.get('schema') != ROLE:
        return None
    need(set(obj) == ROLE_FIELDS and raw == canonical(obj), 'ROLE_SCHEMA')
    need(obj['scope'] == SCOPE, 'ROLE_SCOPE')
    for key in ('attempt_id', 'request_sha256', 'derived_case_id'):
        need(obj[key] == native[key], 'ROLE_IDENTITY')
    need(obj['family_id'] == spec['family_id'] and obj['variant'] == spec['variant'],
         'ROLE_FAMILY_VARIANT')
    role = obj['role']
    need(type(role) is str and role in spec['required_supports'], 'ROLE_UNKNOWN')
    observed, expected = obj['observed'], plan['expected_role_values'][role]
    need(scalar(observed), 'ROLE_VALUE_DOMAIN')
    # bool and int must not compare equal by Python coercion.
    state = 'VERDADERO' if type(observed) is type(expected) and observed == expected else 'FALSO'
    return role, state


def validate_assumptions(row, spec):
    need(type(row) is dict and set(row) == ROW_FIELDS, 'PLAN_ROW')
    expected = row['expected_role_values']
    need(type(expected) is dict and set(expected) == set(spec['required_supports'])
         and all(scalar(v) for v in expected.values()), 'EXPECTED_ROLE_DOMAIN')
    pc = row['preconditions']
    need(type(pc) is dict and set(pc) == set(spec['preconditions'])
         and all(type(v) is str and v in TRUTH for v in pc.values()), 'PRECONDITIONS')
    need(type(row['outcome']) is str and row['outcome'] in OUTCOMES, 'OUTCOME')
    need(type(row['cleanup']) is str and (row['cleanup'] in TRUTH if spec['cleanup_required']
         else row['cleanup'] == 'NO_APLICA'), 'CLEANUP')


def preview(spec, native, plan, compared, pair_verified, session_id):
    """Reuse the existing family rules for explicitly hypothetical assumptions."""
    validate_assumptions(plan, spec)
    complete = set(compared) == set(spec['required_supports'])
    unit = {'family_id': spec['family_id'], 'derived_case_id': native['derived_case_id'],
            'session_id': session_id, 'assessment_index': native['decision_index'],
            'phase': 'PENDIENTE', 'preconditions': plan['preconditions'],
            'supports': compared, 'integrity': 'VERDADERO' if complete and pair_verified else 'ND',
            'provenance': 'VERDADERO', 'cleanup': plan['cleanup'], 'outcome': plan['outcome']}
    protocol = spec['protocol']
    if protocol == 'ssh':
        report = family.ssh.build_ssh_simulation([unit]); family.ssh.verify_ssh_simulation(report)
    elif protocol == 'ftp':
        unit['variant'] = spec['variant']
        report = family.ftp.build_ftp_simulation([unit]); family.ftp.verify_ftp_simulation(report)
    else:
        unit['variant'] = spec['variant']
        report = family.smb.build_smb_simulation([unit]); family.smb.verify_smb_simulation(report)
    decision = report['decisions'][0]
    need(decision['a6_classification'] == 'ND' and decision['technical_truth_accredited'] is False
         and decision['confirmed_rf'] is None and decision['technical_contribution'] is None,
         'PREVIEW_PROMOTION')
    return {'hypothetical_class': decision['hypothetical_result_class'],
            'hypothetical_reason': decision['hypothetical_reason'], 'preview_sha256': report['sha256']}


def build(store_path, *, plan, expected_plan_sha256, receipt_kwargs):
    """Re-read original bytes and evaluate the pinned fixture comparison plan."""
    fingerprint(expected_plan_sha256)
    plan, kw = deepcopy(plan), deepcopy(receipt_kwargs)
    need(type(plan) is dict and set(plan) == {'schema', 'scope', 'provenance_sha256', 'attempts'}
         and plan['schema'] == PLAN and plan['scope'] == SCOPE
         and digest(plan) == expected_plan_sha256, 'PLAN_PIN')
    source = provenance.build(store_path, **kw['provenance_kwargs'])
    report = receipts.build(store_path, **kw)
    need(source['sha256'] == report['provenance_sha256'] == plan['provenance_sha256'], 'SOURCE_PIN')
    eligible = {r['attempt_id']: r for r in source['attempts'] if r['documentary_link_verified']}
    need(type(plan['attempts']) is list and len(plan['attempts']) <= family.MAX_ATTEMPTS, 'PLAN_LIMIT')
    specs = family.family_catalog()
    rows = {}
    for row in plan['attempts']:
        need(type(row) is dict and set(row) == ROW_FIELDS, 'PLAN_ROW')
        aid = row['attempt_id']
        need(type(aid) is str and aid in eligible and aid not in rows, 'PLAN_ATTEMPT')
        fid, variant = row['family_id'], row['variant']
        need(type(fid) is str and (variant is None or type(variant) is str), 'PLAN_FAMILY')
        key = (fid, variant)
        need(key in specs, 'PLAN_VARIANT')
        spec = specs[key]
        native = eligible[aid]
        need(native['protocol'] == spec['protocol'] and native['derived_case_id'].startswith(fid + '-'),
             'PLAN_CASE')
        validate_assumptions(row, spec)
        rows[aid] = row
    need(set(rows) == set(eligible), 'PLAN_COVERAGE')
    entries = report['support_manifest']['entries']
    pairs = {r['attempt_id'] for r in report['parameter_manifest']['entries']}
    results = []
    with material.open_private_root(kw['support_root']) as fd:
        for aid in sorted(rows):
            row, native = rows[aid], eligible[aid]
            spec = specs[(row['family_id'], row['variant'])]
            compared, sources, opaque = {}, {}, []
            for entry in entries:
                if entry['attempt_id'] != aid:
                    continue
                raw = material.read_support(fd, entry['support_sha256'], entry['byte_count'], return_bytes=True)
                matched = compare_role(raw, native, row, spec)
                if matched is None:
                    opaque.append(entry['support_reference']); continue
                role, state = matched
                need(role not in compared, 'DUPLICATE_ROLE')
                compared[role] = state
                sources[role] = entry['support_reference']
            pair = aid in pairs
            all_declared = len([e for e in entries if e['attempt_id'] == aid]) == len(native['declared_support_references'])
            review = preview(spec, native, row, compared, pair and all_declared and not opaque, source['record_id'])
            results.append({'attempt_id': aid, 'family_id': spec['family_id'], 'variant': spec['variant'],
                            'request_sha256': native['request_sha256'], 'report_sha256': native['report_sha256'],
                            'parameter_pair_bytes_verified': pair,
                            'roles': [{'role': role, 'comparison': compared.get(role, 'ND'),
                                       'reference': sources.get(role)} for role in spec['required_supports']],
                            'unrecognized_support_references': sorted(opaque), **review,
                            'a6': 'ND', 'confirmed_rf': None, 'physical_freshness_accredited': False})
    need(receipts.verify(report, report['sha256'], store_path, **kw), 'RECEIPT_REPLAY')
    out = {'schema': SCHEMA, 'scope': SCOPE, 'plan_sha256': expected_plan_sha256,
           'receipt_material_sha256': report['sha256'], 'provenance_sha256': source['sha256'],
           'catalog_families': 25, 'catalog_variants': 29, 'attempts': results, 'a6': 'ND',
           'technical_truth_accredited': False, 'confirmed_rf': None, 'physical_freshness_accredited': False,
           'published_generation': None, 'operational_dispatch': False, 'experimental_admitted': 0, 'p8': 'NO-GO'}
    out['sha256'] = digest(out)
    return out


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    need(type(report) is dict and report.get('sha256') == expected_report_sha256
         and canonical(report) == canonical(build(store_path, **kwargs)), 'REPLAY')
    return True
