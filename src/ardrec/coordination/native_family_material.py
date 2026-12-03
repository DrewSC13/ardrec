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
    if type(plan) is dict and plan.get("schema") == SUFFICIENCY_PLAN:
        return _build_read_sufficiency(store_path, plan=plan, expected_plan_sha256=expected_plan_sha256,
                                       receipt_kwargs=receipt_kwargs)
    if type(plan) is dict and plan.get("schema") == READ_PLAN:
        return _build_read_content(store_path, plan=plan, expected_plan_sha256=expected_plan_sha256,
                                   receipt_kwargs=receipt_kwargs)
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

# Native content extraction: unlike the generic fixture role format, the input
# here is the actual retained resource byte sequence, with no JSON envelope.
READ_SCHEMA = 'ardrec-al06-native-read-content-1'
READ_PLAN = READ_SCHEMA + '-plan'
READ_SCOPE = 'RECEIPT_BOUND_READ_CONTENT_COMPARISON_ONLY'
READ_FAMILIES = {'SSH-T06': 'ssh', 'FTP-T06': 'ftp', 'SMB-T07': 'smb'}
READ_FIELDS = {'attempt_id', 'request_sha256', 'derived_case_id', 'condition_id',
               'family_id', 'read_reference', 'expected_content_sha256', 'expected_byte_count'}


def _read_compare(raw, expected_pin, expected_size):
    """Extract the actual digest and length from bounded original resource bytes."""
    from hashlib import sha256
    fingerprint(expected_pin)
    need(type(expected_size) is int and 0 < expected_size <= material.MAX_SUPPORT_BYTES,
         'READ_EXPECTED_SIZE')
    need(type(raw) is bytes and len(raw) <= material.MAX_SUPPORT_BYTES, 'READ_SIZE')
    observed = sha256(raw).hexdigest()
    return {'observed_content_sha256': observed, 'observed_byte_count': len(raw),
            'reference_comparison': 'MATCH' if (observed == expected_pin and
                                               len(raw) == expected_size) else 'MISMATCH'}


def _read_plan(plan, pin, source):
    fingerprint(pin)
    need(type(plan) is dict and set(plan) == {'schema', 'scope', 'provenance_sha256', 'attempts'}
         and plan['schema'] == READ_PLAN and plan['scope'] == READ_SCOPE
         and digest(plan) == pin and plan['provenance_sha256'] == source['sha256'], 'READ_PLAN_PIN')
    specs = family.family_catalog()
    eligible = {}
    for native in source['attempts']:
        if not native['documentary_link_verified']:
            continue
        matches = [fid for fid in READ_FAMILIES if native['derived_case_id'].startswith(fid + '-')]
        if not matches:
            continue
        need(len(matches) == 1, 'READ_CASE_AMBIGUOUS')
        fid = matches[0]; aid = native['attempt_id']
        spec = specs[(fid, None)]
        need(native['protocol'] == READ_FAMILIES[fid] == spec['protocol'] and
             {'RESOURCE_READ', 'KNOWN_CONTENT_DIGEST'} <= set(spec['required_supports']) and
             aid not in eligible, 'READ_FAMILY_BINDING')
        eligible[aid] = (native, spec)
    need(type(plan['attempts']) is list and len(plan['attempts']) <= family.MAX_ATTEMPTS, 'READ_PLAN_LIMIT')
    rows = {}
    for row in plan['attempts']:
        need(type(row) is dict and set(row) == READ_FIELDS, 'READ_PLAN_ROW')
        aid = row['attempt_id']
        need(type(aid) is str and aid in eligible and aid not in rows, 'READ_PLAN_ATTEMPT')
        native, spec = eligible[aid]
        need(all(row[k] == native[k] for k in ('request_sha256', 'derived_case_id', 'condition_id'))
             and row['family_id'] == spec['family_id'], 'READ_PLAN_IDENTITY')
        ref = row['read_reference']
        need(type(ref) is str and ref in native['declared_support_references'], 'READ_REFERENCE_NOT_DECLARED')
        # A symbolic legacy reference has no original-byte identity. It remains ND;
        # the receipt producer cannot map such a reference to a content hash.
        fingerprint(row['expected_content_sha256'])
        need(type(row['expected_byte_count']) is int and
             0 < row['expected_byte_count'] <= material.MAX_SUPPORT_BYTES, 'READ_EXPECTED_SIZE')
        rows[aid] = row
    need(set(rows) == set(eligible), 'READ_PLAN_COVERAGE')
    return rows, eligible


def _build_read_content(store_path, *, plan, expected_plan_sha256, receipt_kwargs):
    """Read-only, source-bound extractor for the three known-resource families.

    The plan identifies the documentary read role and expected digest, not an
    independently verified physical action or a prospectively frozen reference.
    Never derive an A6 negative from a mismatch, or an A6 positive from a match.
    """
    plan, kw = deepcopy(plan), deepcopy(receipt_kwargs)
    source = provenance.build(store_path, **kw['provenance_kwargs'])
    rows, eligible = _read_plan(plan, expected_plan_sha256, source)
    receipt = receipts.build(store_path, **kw)
    need(source['sha256'] == receipt['provenance_sha256'], 'READ_SOURCE_PIN')
    result = _read_content_from_sources(expected_plan_sha256, kw, source, rows, eligible, receipt)
    need(receipts.verify(receipt, receipt['sha256'], store_path, **kw), 'READ_RECEIPT_REPLAY')
    return result


def _read_content_from_sources(expected_plan_sha256, kw, source, rows, eligible, receipt):
    """Internal evaluation over freshly replayed source and receipt material."""
    need(source['sha256'] == receipt['provenance_sha256'], 'READ_SOURCE_PIN')
    entries = {(e['attempt_id'], e['support_reference']): e for e in receipt['support_manifest']['entries']}
    need(len(entries) == len(receipt['support_manifest']['entries']), 'READ_DUPLICATE_ENTRY')
    parameters = {p['attempt_id']: p for p in receipt['parameter_report']['attempts']}
    statuses = {(x['attempt_id'], x['reference']): x['status'] for x in receipt['reference_statuses']
                if x['kind'] == 'SUPPORT'}
    results = []
    with material.open_private_root(kw['support_root']) as fd:
        for aid in sorted(rows):
            row = rows[aid]; native, spec = eligible[aid]
            ref = row['read_reference']; key = (aid, ref)
            entry = entries.get(key); param = parameters[aid]
            comparison = {'observed_content_sha256': None, 'observed_byte_count': None,
                          'reference_comparison': 'ND'}
            need(key in statuses, 'READ_MATERIAL_STATUS')
            if entry is not None:
                raw = material.read_support(fd, entry['support_sha256'], entry['byte_count'], return_bytes=True)
                need(receipts.reference(raw) == ref and statuses[key] == 'CONTENT_BYTES_VERIFIED',
                     'READ_CONTENT_REFERENCE')
                comparison = _read_compare(raw, row['expected_content_sha256'], row['expected_byte_count'])
            else:
                need(statuses[key] != 'CONTENT_BYTES_VERIFIED', 'READ_MANIFEST_MISSING')
            results.append({**row, 'protocol': spec['protocol'], 'report_sha256': native['report_sha256'],
                            'reconciled_result_sha256': native.get('reconciled_result_sha256'),
                            'incorporation_event': native['incorporation_event'],
                            'incorporation_generation': native['incorporation_generation'],
                            'read_material_status': statuses[key], **comparison,
                            'parameter_comparison': param['comparison'],
                            'parameter_pair_bytes_verified': (param['declared_bytes_verified'] and
                                                              param['effective_bytes_verified']),
                            'documentary_digest_computed': entry is not None,
                            'independent_digest_record_accredited': False,
                            'required_roles': [{'role': role, 'technical_truth': 'ND'}
                                               for role in spec['required_supports']],
                            'physical_origin_accredited': False, 'physical_vigencia': 'ND',
                            'reference_custody_accredited': False, 'a6': 'ND', 'confirmed_rf': None})
    result = {'schema': READ_SCHEMA, 'scope': READ_SCOPE, 'plan_sha256': expected_plan_sha256,
              'receipt_material_sha256': receipt['sha256'], 'provenance_sha256': source['sha256'],
              'supported_families': sorted(READ_FAMILIES), 'attempts': results,
              'other_linked_attempts_not_reviewed': sum(r['documentary_link_verified'] for r in source['attempts']) - len(results),
              'comparison_counts': {s: sum(x['reference_comparison'] == s for x in results)
                                    for s in ('MATCH', 'MISMATCH', 'ND')},
              'a6': 'ND', 'technical_truth_accredited': False, 'physical_freshness_accredited': False,
              'effective_parameters_accredited': False, 'confirmed_rf': None, 'published_generation': None,
              'operational_dispatch': False, 'experimental_admitted': 0, 'p8': 'NO-GO'}
    result['sha256'] = digest(result)
    return result

# Versioned read-evidence sufficiency: the legacy fixture and native read
# plans remain replayable. These sidecars describe captured material; they
# are not independent attestations and cannot establish operational truth.
SUFFICIENCY_SCHEMA = 'ardrec-al06-read-sufficiency-1'
SUFFICIENCY_PLAN = SUFFICIENCY_SCHEMA + '-plan'
SUFFICIENCY_SCOPE = 'READ_DOCUMENTARY_CORROBORATION_ONLY'
DIGEST_RECORD = SUFFICIENCY_SCHEMA + '-digest'
TRANSFER_RECORD = SUFFICIENCY_SCHEMA + '-ftp-transfer'
RECORD_IDENTITY = ('attempt_id', 'request_sha256', 'derived_case_id',
                   'condition_id', 'family_id', 'read_reference')
SUFFICIENCY_FIELDS = {'attempt_id', 'digest_reference', 'transfer_reference'}


def _record(raw, read, kind):
    """Strict bounded parser of a retained sidecar, never an execution permit."""
    if len(raw) > MAX_ROLE_BYTES:
        return None
    try:
        obj = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError):
        return None
    if type(obj) is not dict or obj.get('schema') != kind:
        return None
    fields = ({'observed_content_sha256', 'observed_byte_count'} if kind == DIGEST_RECORD
              else {'final_reply_code', 'transferred_byte_count'})
    need(set(obj) == {'schema', 'scope', *RECORD_IDENTITY} | fields
         and raw == canonical(obj), 'SUFFICIENCY_RECORD_SCHEMA')
    need(obj['scope'] == SUFFICIENCY_SCOPE and all(obj[k] == read[k] for k in RECORD_IDENTITY),
         'SUFFICIENCY_RECORD_IDENTITY')
    size = obj['observed_byte_count' if kind == DIGEST_RECORD else 'transferred_byte_count']
    need(type(size) is int and 0 <= size <= material.MAX_SUPPORT_BYTES, 'SUFFICIENCY_RECORD_SIZE')
    if kind == DIGEST_RECORD:
        fingerprint(obj['observed_content_sha256'])
    else:
        need(type(obj['final_reply_code']) is int and 100 <= obj['final_reply_code'] <= 599,
             'SUFFICIENCY_FTP_REPLY')
    return obj


def _corroboration(raw, read, kind):
    if raw is None:
        return 'MISSING'
    obj = _record(raw, read, kind)
    if obj is None:
        return 'UNRECOGNIZED'
    if read['observed_byte_count'] is None:
        return 'ND'
    if kind == DIGEST_RECORD:
        match = (obj['observed_content_sha256'] == read['observed_content_sha256'] and
                 obj['observed_byte_count'] == read['observed_byte_count'])
    else:
        # A success code alone is never evidence of completed transfer.
        # This is a comparison of two retained records, not protocol attestation.
        match = (obj['final_reply_code'] in (226, 250) and
                 obj['transferred_byte_count'] == read['observed_byte_count'])
    return 'CONSISTENT' if match else 'CONTRADICTORY'


def _sufficiency_row(read, spec, digest_state, transfer_state):
    states = [digest_state] + ([transfer_state] if spec['protocol'] == 'ftp' else [])
    if read['reference_comparison'] == 'MISMATCH' or 'CONTRADICTORY' in states:
        content = 'CONTRADICTORY_DOCUMENTARY_CONTENT'
    elif read['reference_comparison'] == 'MATCH' and all(x == 'CONSISTENT' for x in states):
        content = 'CORROBORATED_DOCUMENTARY_CONTENT'
    else:
        content = 'INCOMPLETE_DOCUMENTARY_CONTENT'
    complete = content == 'CORROBORATED_DOCUMENTARY_CONTENT' and read['parameter_pair_bytes_verified']
    # Every technical role remains ND. No independently established target,
    # preconditions, effective application, reference custody or freshness.
    roles = {'RESOURCE_READ': read['reference_comparison'], 'KNOWN_CONTENT_DIGEST': digest_state,
             'CONTROL_DATA_CORRELATION': transfer_state}
    required = [{'role': role, 'documentary_comparison': roles.get(role, 'ND'), 'technical_truth': 'ND'}
                for role in spec['required_supports']]
    blockers = ['INDEPENDENT_TARGET_AND_PROVENANCE_UNACCREDITED', 'PRECONDITIONS_UNACCREDITED',
                'EFFECTIVE_PARAMETER_APPLICATION_UNACCREDITED', 'REFERENCE_CUSTODY_UNACCREDITED',
                'PHYSICAL_FRESHNESS_UNACCREDITED', 'OPERATIONAL_AUTHORITY_UNACCREDITED']
    if not read['parameter_pair_bytes_verified']:
        blockers.append('PARAMETER_MATERIAL_INCOMPLETE')
    if content != 'CORROBORATED_DOCUMENTARY_CONTENT':
        blockers.append(content)
    return {'content_sufficiency': content, 'digest_record_comparison': digest_state,
            'transfer_record_comparison': transfer_state, 'content_and_parameter_material_complete': complete,
            'required_roles': required, 'technical_sufficient': False,
            'admission_disposition': 'NO_ADMITIDO' if complete else 'INCONCLUSO',
            'blockers': blockers, 'a6': 'ND', 'confirmed_contribution': None, 'confirmed_rf': None,
            'physical_vigencia': 'ND', 'a8_transition': None, 'a9_numeric_publication': 'DENIED'}


def _build_read_sufficiency(store_path, *, plan, expected_plan_sha256, receipt_kwargs):
    fingerprint(expected_plan_sha256)
    plan, kw = deepcopy(plan), deepcopy(receipt_kwargs)
    need(type(plan) is dict and set(plan) == {'schema', 'scope', 'read_plan', 'read_plan_sha256', 'attempts'}
         and plan['schema'] == SUFFICIENCY_PLAN and plan['scope'] == SUFFICIENCY_SCOPE
         and digest(plan) == expected_plan_sha256, 'SUFFICIENCY_PLAN_PIN')
    # Two full, independent readings of all material. Each receipt producer
    # still verifies provenance, support, parameters, root identity and bytes.
    first = _sufficiency_snapshot(store_path, plan, expected_plan_sha256, kw)
    last = _sufficiency_snapshot(store_path, plan, expected_plan_sha256, kw)
    need(canonical(first[1]) == canonical(last[1]), 'SUFFICIENCY_SOURCE_REPLAY')
    need(canonical(first[2]) == canonical(last[2]), 'SUFFICIENCY_RECEIPT_REPLAY')
    need(canonical(first[3]) == canonical(last[3]), 'SUFFICIENCY_READ_REPLAY')
    need(canonical(first[0]) == canonical(last[0]), 'SUFFICIENCY_REPLAY')
    # End-of-operation receipt replay covers every retained object, including
    # parameters and unassigned supports, after the last semantic read.
    need(receipts.verify(last[2], last[2]['sha256'], store_path, **kw),
         'SUFFICIENCY_RECEIPT_REPLAY')
    return first[0]


def _sufficiency_snapshot(store_path, plan, expected_plan_sha256, kw):
    """Compute one entire snapshot; never accept a caller-provided report."""
    native = provenance.build(store_path, **kw['provenance_kwargs'])
    read_rows, read_eligible = _read_plan(plan['read_plan'], plan['read_plan_sha256'], native)
    receipt = receipts.build(store_path, **kw)
    read_report = _read_content_from_sources(plan['read_plan_sha256'], kw, native,
                                            read_rows, read_eligible, receipt)
    need(native['sha256'] == receipt['provenance_sha256'] == read_report['provenance_sha256']
         and receipt['sha256'] == read_report['receipt_material_sha256'], 'SUFFICIENCY_SOURCE_PIN')
    eligible = {r['attempt_id']: r for r in read_report['attempts']}
    original = {r['attempt_id']: r for r in native['attempts'] if r['documentary_link_verified']}
    need(type(plan['attempts']) is list and len(plan['attempts']) <= family.MAX_ATTEMPTS,
         'SUFFICIENCY_PLAN_LIMIT')
    rows = {}
    for row in plan['attempts']:
        need(type(row) is dict and set(row) == SUFFICIENCY_FIELDS, 'SUFFICIENCY_PLAN_ROW')
        aid = row['attempt_id']
        need(type(aid) is str and aid in eligible and aid not in rows, 'SUFFICIENCY_ATTEMPT')
        read = eligible[aid]
        refs = [read['read_reference']]
        for field in ('digest_reference', 'transfer_reference'):
            ref = row[field]
            if field == 'transfer_reference' and read['protocol'] != 'ftp':
                need(ref is None, 'SUFFICIENCY_FOREIGN_TRANSFER')
            if ref is not None:
                need(type(ref) is str and ref in original[aid]['declared_support_references'],
                     'SUFFICIENCY_UNDECLARED_REFERENCE')
                need(ref not in refs, 'SUFFICIENCY_ROLE_ALIAS')
                refs.append(ref)
        rows[aid] = row
    need(set(rows) == set(eligible), 'SUFFICIENCY_PLAN_COVERAGE')
    entries = {(r['attempt_id'], r['support_reference']): r for r in receipt['support_manifest']['entries']}
    need(len(entries) == len(receipt['support_manifest']['entries']), 'SUFFICIENCY_DUPLICATE_ENTRY')
    specs = family.family_catalog(); results = []
    with material.open_private_root(kw['support_root']) as fd:
        def read_bytes(aid, ref):
            entry = entries.get((aid, ref))
            if entry is None:
                return None
            raw = material.read_support(fd, entry['support_sha256'], entry['byte_count'], return_bytes=True)
            need(receipts.reference(raw) == ref, 'SUFFICIENCY_CONTENT_REFERENCE')
            return raw
        for aid in sorted(rows):
            row, read = rows[aid], eligible[aid]
            spec = specs[(read['family_id'], None)]
            ds = _corroboration(read_bytes(aid, row['digest_reference']), read, DIGEST_RECORD)
            ts = (_corroboration(read_bytes(aid, row['transfer_reference']), read, TRANSFER_RECORD)
                  if read['protocol'] == 'ftp' else 'NOT_APPLICABLE')
            used = {read['read_reference'], row['digest_reference'], row['transfer_reference']}
            results.append({**row, **{k: read[k] for k in (*RECORD_IDENTITY, 'protocol', 'report_sha256',
                 'reconciled_result_sha256', 'incorporation_event', 'incorporation_generation',
                 'reference_comparison', 'observed_content_sha256', 'observed_byte_count',
                 'parameter_comparison', 'parameter_pair_bytes_verified')},
                 'unassigned_support_references': sorted(set(original[aid]['declared_support_references']) - used),
                 'independent_digest_record_accredited': False, 'physical_transfer_accredited': False,
                 **_sufficiency_row(read, spec, ds, ts)})
    result = {'schema': SUFFICIENCY_SCHEMA, 'scope': SUFFICIENCY_SCOPE, 'plan_sha256': expected_plan_sha256,
              'native_read_report_sha256': read_report['sha256'], 'provenance_sha256': native['sha256'],
              'receipt_material_sha256': receipt['sha256'], 'attempts': results,
              'supported_families': sorted(READ_FAMILIES),
              'other_linked_attempts_not_reviewed': read_report['other_linked_attempts_not_reviewed'],
              'a6': 'ND', 'technical_truth_accredited': False, 'technical_conditions_accredited': 0,
              'physical_freshness_accredited': False, 'confirmed_rf': None, 'published_generation': None,
              'operational_dispatch': False, 'experimental_admitted': 0, 'p8': 'NO-GO'}
    result['sha256'] = digest(result)
    return result, native, receipt, read_report
