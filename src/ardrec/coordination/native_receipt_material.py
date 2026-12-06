"""Produce private material manifests from native receipt content references.

Legacy symbolic references cannot bind bytes. No observation, dispatch or A9 write.
"""
from copy import deepcopy
import hashlib
import os
import re

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.analytical_references import fingerprint, identifier
from ardrec.coordination import native_parameter_material as parameters
from ardrec.evidence import native_evidence_provenance as provenance
from ardrec.evidence import native_support_integrity as material

SCHEMA = 'ardrec-al06-receipt-material-1'
PREFIX = 'sha256:'


def need(ok, code):
    if not ok:
        raise ValueError('AL06_RECEIPT_MATERIAL_' + code)


def reference(raw):
    """Content identity for already captured bytes, not a technical claim."""
    need(type(raw) is bytes and len(raw) <= material.MAX_SUPPORT_BYTES, 'BYTE_LIMIT')
    return PREFIX + hashlib.sha256(raw).hexdigest()


def _pin(ref):
    identifier(ref)
    if not ref.startswith(PREFIX):
        return None
    need(re.fullmatch(r'sha256:[0-9a-f]{64}', ref) is not None, 'REFERENCE_FORMAT')
    return ref[len(PREFIX):]


def _descriptor(fd, ref, budget, *, nonempty=False):
    pin = _pin(ref)
    if pin is None:
        return None, 'LEGACY_UNBOUND_REFERENCE'
    try:
        info = os.stat(pin + '.bin', dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None, 'CONTENT_FILE_MISSING'
    size = info.st_size
    need(0 <= size <= material.MAX_SUPPORT_BYTES and (not nonempty or size > 0), 'SIZE')
    budget[0] += size
    need(budget[0] <= material.MAX_TOTAL_BYTES, 'TOTAL_BYTES')
    # Reuse the original no-follow, owner, permissions, inode and SHA checks.
    material.read_support(fd, pin, size)
    return {'sha256': pin, 'byte_count': size}, 'CONTENT_BYTES_VERIFIED'


def _inventory(source, catalog, support_root, parameter_root):
    _, bindings = provenance.validate_catalog(catalog, source['catalog_sha256'])
    parameters._seal(source, source['sha256'])
    need(source['technical_truth_accredited'] is False, 'SOURCE_PROMOTION')
    expected = material.expected_supports(source)
    se, pe, statuses = [], [], []
    budget = [0]
    with material.open_private_root(support_root) as sf, material.open_private_root(parameter_root) as pf:
        roots = [(support_root, sf), (parameter_root, pf)]
        identities = [(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for _, fd in roots]
        for key, row in sorted(expected.items()):
            desc, status = _descriptor(sf, row['support_reference'], budget)
            statuses.append({'attempt_id': key[0], 'kind': 'SUPPORT', 'reference': key[1], 'status': status})
            if desc is not None:
                se.append({**row, 'support_sha256': desc['sha256'], 'byte_count': desc['byte_count']})
        linked = [r for r in source['attempts'] if r['documentary_link_verified'] is True]
        need(len({r['attempt_id'] for r in linked}) == len(linked), 'DUPLICATE_ATTEMPT')
        for row in linked:
            aid = row['attempt_id']
            b = bindings[(row['service_scenario_id'], row['derived_case_id'])]
            declared, effective = b['parameters_reference'], row['effective_parameters_reference']
            d, ds = _descriptor(pf, declared, budget, nonempty=True)
            e, es = _descriptor(pf, effective, budget, nonempty=True)
            for kind, ref, status in [('DECLARED', declared, ds), ('EFFECTIVE', effective, es)]:
                statuses.append({'attempt_id': aid, 'kind': kind, 'reference': ref, 'status': status})
            if d is not None and e is not None:
                pe.append({'attempt_id': aid, 'native_provenance_row_sha256': digest(row),
                           'profile_reference': b['profile_reference'],
                           'declared_parameters_reference': declared,
                           'effective_parameters_reference': effective, 'declared': d, 'effective': e})
        for (root, _), identity in zip(roots, identities, strict=True):
            with material.open_private_root(root) as check:
                st = os.fstat(check)
                need((st.st_dev, st.st_ino) == identity, 'ROOT_REPLACED')
    sm = {'schema': material.MANIFEST_SCHEMA, 'provenance_sha256': source['sha256'], 'entries': se}
    return sm, pe, sorted(statuses, key=lambda r: (r['attempt_id'], r['kind'], r['reference']))


def build(store_path, *, provenance_kwargs, support_root, parameter_root):
    """Recover pinned source; derive manifests with no caller reference-to-hash map."""
    kw = deepcopy(provenance_kwargs)
    source = provenance.build(store_path, **kw)
    catalog = kw['catalog']
    # A compound review needs one independent source replay on each side of
    # all byte reads, not nested complete journal replays for each subreport.
    # Keep both content readbacks and the exact report equality check.
    try:
        sm, pe, status = _inventory(source, catalog, support_root, parameter_root)
        support_args = dict(support_root=support_root, manifest=sm,
                            expected_manifest_sha256=digest(sm))
        sr = material._evaluate(source, **support_args)
        pm = {'schema': parameters.MANIFEST, **{k: source[k] for k in parameters.CONTEXT},
              'provenance_sha256': source['sha256'], 'support_report_sha256': sr['sha256'],
              'catalog_sha256': source['catalog_sha256'], 'entries': pe}
        pr = parameters._evaluate(source, sr, catalog, pm, digest(pm), parameter_root)
        need(pr['parameter_pairs_verified'] == len(pe) and sr['verified_supports'] == len(sm['entries']),
             'MATERIAL_DISAPPEARED')
        need(canonical([sm, pe, status]) == canonical(_inventory(source, catalog, support_root, parameter_root)),
             'MATERIAL_REPLAY')
        need(canonical(sr) == canonical(material._evaluate(source, **support_args)), 'SUPPORT_REPLAY')
    except material.SupportContentRejected:
        need(provenance.verify(source, source['sha256'], store_path, **kw), 'SOURCE_REPLAY')
        raise
    need(provenance.verify(source, source['sha256'], store_path, **kw), 'SOURCE_REPLAY')
    out = {'schema': SCHEMA, 'scope': 'NATIVE_CONTENT_REFERENCES_ONLY',
           **{k: source[k] for k in parameters.CONTEXT}, 'provenance_sha256': source['sha256'],
           'support_manifest': sm, 'support_manifest_sha256': digest(sm),
           'parameter_manifest': pm, 'parameter_manifest_sha256': digest(pm),
           'support_report_sha256': sr['sha256'], 'parameter_report': pr,
           'reference_statuses': status, 'content_bound_parameter_pairs': pr['parameter_pairs_verified'],
           'content_bound_supports': sr['verified_supports'], 'technical_truth_accredited': False,
           'effective_parameters_accredited': False, 'physical_freshness_accredited': False,
           'confirmed_rf': None, 'a6': 'ND', 'p8': 'NO-GO', 'operational_dispatch': False,
           'published_generation': None, 'experimental_admitted': 0}
    out['sha256'] = digest(out)
    return out


def verify(report, expected_report_sha256, store_path, **kwargs):
    fingerprint(expected_report_sha256)
    parameters._seal(report, expected_report_sha256)
    need(canonical(report) == canonical(build(store_path, **kwargs)), 'REPLAY')
    return True
