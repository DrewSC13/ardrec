"""Replay pinned parameter material and support coverage, without physical promotion."""
from copy import deepcopy
from os import fstat

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint, identifier
from ardrec.coordination import native_admission as admission
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material

SCHEMA = 'ardrec-al06-parameter-material-1'
MANIFEST = SCHEMA + '-manifest'
CONTEXT = ('record_id', 'execution_id', 'configuration_sha256', 'generation', 'head_sha256')
FIELDS = {'attempt_id', 'native_provenance_row_sha256', 'profile_reference',
          'declared_parameters_reference', 'effective_parameters_reference', 'declared', 'effective'}


def need(ok, code):
    if not ok:
        raise ValueError('AL06_PARAMETER_' + code)


def _seal(doc, pin):
    fingerprint(pin)
    need(type(doc) is dict and doc.get('sha256') == pin and
         digest({k: v for k, v in doc.items() if k != 'sha256'}) == pin, 'SOURCE_SEAL')


def _descriptor(desc):
    need(type(desc) is dict and set(desc) == {'sha256', 'byte_count'}, 'DESCRIPTOR')
    fingerprint(desc['sha256'])
    n = desc['byte_count']
    need(type(n) is int and 0 < n <= material.MAX_SUPPORT_BYTES, 'SIZE')
    return n


def _read(root, desc):
    try:
        material.read_support(root, desc['sha256'], desc['byte_count'])
    except FileNotFoundError:
        return False
    return True


def _evaluate(source, supports, catalog, manifest, pin, parameter_root):
    """Private material comparison. Pins authenticate bytes, not execution truth."""
    _seal(source, source['sha256']); _seal(supports, supports['sha256'])
    fingerprint(pin)
    need(type(manifest) is dict and set(manifest) == {'schema', *CONTEXT,
         'provenance_sha256', 'support_report_sha256', 'catalog_sha256', 'entries'}, 'MANIFEST_SCHEMA')
    need(manifest['schema'] == MANIFEST and digest(manifest) == pin, 'MANIFEST_PIN')
    need(all(manifest[k] == source[k] == supports[k] for k in CONTEXT), 'CONTEXT')
    need(manifest['provenance_sha256'] == supports['provenance_sha256'] == source['sha256'] and
         manifest['support_report_sha256'] == supports['sha256'] and
         manifest['catalog_sha256'] == source['catalog_sha256'] == digest(catalog), 'SOURCE_BINDING')
    need(source['technical_truth_accredited'] is False and supports['technical_truth_accredited'] is False,
         'SOURCE_PROMOTION')
    _, bindings = provenance.validate_catalog(catalog, source['catalog_sha256'])
    linked = [r for r in source['attempts'] if r['documentary_link_verified'] is True]
    by = {r['attempt_id']: r for r in linked}
    need(len(by) == len(linked), 'DUPLICATE_ATTEMPT')
    entries = manifest['entries']
    need(type(entries) is list and len(entries) <= material.MAX_ENTRIES, 'INVENTORY')
    index = {}; total = 0
    for row in entries:
        need(type(row) is dict and set(row) == FIELDS, 'ENTRY_SCHEMA')
        aid = row['attempt_id']; identifier(aid)
        need(aid in by and aid not in index, 'ENTRY_BINDING')
        r = by[aid]; b = bindings[(r['service_scenario_id'], r['derived_case_id'])]
        need(row['native_provenance_row_sha256'] == digest(r), 'RECEIPT_PIN')
        need(row['profile_reference'] == b['profile_reference'] and
             row['declared_parameters_reference'] == b['parameters_reference'] and
             row['effective_parameters_reference'] == r['effective_parameters_reference'], 'REFERENCE')
        for k in ('profile_reference', 'declared_parameters_reference', 'effective_parameters_reference'):
            identifier(row[k])
        total += _descriptor(row['declared']) + _descriptor(row['effective'])
        need(total <= material.MAX_TOTAL_BYTES, 'TOTAL_BYTES')
        index[aid] = row
    expected = material.expected_supports(source)
    actual = {}
    for row in supports['supports']:
        key = (row['attempt_id'], row['support_reference'])
        need(key in expected and key not in actual and
             all(row[k] == v for k, v in expected[key].items()), 'SUPPORT_BINDING')
        need(type(row['bytes_verified']) is bool, 'SUPPORT_STATUS')
        if row['bytes_verified']:
            fingerprint(row['support_sha256'])
        actual[key] = row
    need(set(actual) == set(expected), 'SUPPORT_INVENTORY')
    out = []
    with material.open_private_root(parameter_root) as fd:
        before = fstat(fd)
        for aid, r in sorted(by.items()):
            entry = index.get(aid)
            ds = es = False; comparison = 'ND'
            if entry is not None:
                ds = _read(fd, entry['declared']); es = _read(fd, entry['effective'])
                if ds and es:
                    comparison = 'BYTE_IDENTICAL' if entry['declared'] == entry['effective'] else 'BYTE_DIFFERENT'
            rows = [actual[k] for k in sorted(actual) if k[0] == aid]
            count = sum(x['bytes_verified'] for x in rows)
            out.append({'attempt_id': aid, 'service_scenario_id': r['service_scenario_id'],
                        'condition_id': r['condition_id'], 'receipt_sha256': digest(r),
                        'parameter_entry_sha256': None if entry is None else digest(entry),
                        'declared_bytes_verified': ds, 'effective_bytes_verified': es,
                        'comparison': comparison, 'support_coverage': material.coverage(count, len(rows)),
                        'verified_support_count': count, 'declared_support_count': len(rows),
                        'technical_classification': 'ND', 'physical_vigencia': 'ND',
                        'effective_parameters_accredited': False, 'confirmed_contribution': None})
        with material.open_private_root(parameter_root) as check:
            after = fstat(check)
            need((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino), 'ROOT_REPLACED')
    report = {'schema': SCHEMA, **{k: source[k] for k in CONTEXT},
              'provenance_sha256': source['sha256'], 'support_report_sha256': supports['sha256'],
              'manifest_sha256': pin, 'attempts': out,
              'parameter_pairs_verified': sum(x['declared_bytes_verified'] and x['effective_bytes_verified'] for x in out),
              'technical_truth_accredited': False, 'effective_parameters_accredited': False,
              'physical_freshness_accredited': False, 'a6': 'ND', 'confirmed_rf': None,
              'operational_dispatch': False, 'published_generation': None,
              'experimental_admitted': 0, 'p8': 'NO-GO'}
    report['sha256'] = digest(report)
    return report


def build(store_path, *, lifecycle_kwargs, expected_lifecycle_sha256,
          manifest, expected_manifest_sha256, parameter_root):
    kwargs = deepcopy(lifecycle_kwargs); manifest = deepcopy(manifest)
    args = dict(lifecycle_kwargs=kwargs, expected_lifecycle_sha256=expected_lifecycle_sha256)
    a = admission.build(store_path, **args)
    support_args = kwargs['chain_kwargs']['family_kwargs']['support_kwargs']
    native = support_args['provenance_kwargs']
    p = provenance.build(store_path, **native)
    s = material.build(store_path, **support_args)
    need(p['sha256'] == a['provenance_sha256'], 'ADMISSION_BINDING')
    out = _evaluate(p, s, native['catalog'], manifest, expected_manifest_sha256, parameter_root)
    need(admission.verify(a, a['sha256'], store_path, **args), 'ADMISSION_REPLAY')
    need(material.verify(s, s['sha256'], store_path, **support_args), 'SUPPORT_REPLAY')
    need(canonical(out) == canonical(_evaluate(p, s, native['catalog'], manifest,
         expected_manifest_sha256, parameter_root)), 'PARAMETER_REPLAY')
    out.pop('sha256'); out['admission_sha256'] = a['sha256']; out['sha256'] = digest(out)
    return out


def verify(report, expected_report_sha256, store_path, **kwargs):
    _seal(report, expected_report_sha256)
    need(canonical(report) == canonical(build(store_path, **kwargs)), 'REPLAY')
    return True
