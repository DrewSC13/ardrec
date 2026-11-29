"""Private explicit documentary transaction intent; no operational authority."""
from pathlib import Path
import os
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r414_reviewed_risk as risk

SCHEMA = 'ARDREC-R442-DOCUMENTARY-INTENT-v1'


def _inputs(reviews, supports):
    inv.need(type(reviews) is list and 1 <= len(reviews) <= 2048, 'INTENT_REVIEWS')
    raw = risk.canonical(reviews)
    inv.need(len(raw) <= durable.MAX_REVIEW_BYTES and type(supports) is dict, 'INTENT_INPUT_DOMAIN')
    inv.need(len(supports) <= 32768, 'INTENT_SUPPORT_COUNT')
    total = 0
    for h, data in supports.items():
        risk.pin(h)
        inv.need(type(data) is bytes and 0 < len(data) <= 1024*1024 and inv.sha(data) == h, 'INTENT_SUPPORT_BYTES')
        total += len(data)
        inv.need(total <= durable.MAX_BYTES, 'INTENT_SUPPORT_LIMIT')
    return inv.sha(raw), inv.sha(inv.canonical(sorted(supports)))


def _context(store):
    return dict(schema=SCHEMA, scope='DOCUMENTARY_ONLY', material_sha256=store.material_pin,
                exclusions_sha256=inv.sha(inv.canonical(sorted(store.excluded))),
                a9='NOT_PUBLISHED', p8='NO-GO')


def _write(path, raw):
    path = Path(path)
    durable.private_dir(path.parent)
    inv.need(path.is_absolute() and path.resolve() == path, 'INTENT_PATH')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(store, expected, reviews, supports, path):
    """Persist a pinned intent outside the session; preview never commits."""
    path = Path(path)
    durable.private_dir(path.parent)
    inv.need(not path.is_relative_to(store.directory), 'INTENT_OUTSIDE_SESSION')
    rh, sh = _inputs(reviews, supports)
    candidate = store.preview_append(expected, reviews, supports)
    inv.need(candidate['previous_sha256'] == expected and candidate['generation'] >= 1, 'INTENT_PREDECESSOR')
    body = dict(**_context(store), previous_sha256=expected, next_sha256=candidate['sha256'],
                next_generation=candidate['generation'], reviews_sha256=rh, supports_sha256=sh)
    receipt = inv.seal(body)
    _write(path, inv.canonical(receipt))
    inv.need(load(store, path, receipt['sha256']) == receipt, 'INTENT_READBACK')
    return receipt


def load(store, path, expected_receipt):
    """Never derive trust from an unpinned receipt or from the current database."""
    path = Path(path)
    durable.private_dir(path.parent)
    inv.need(not path.is_relative_to(store.directory), 'INTENT_OUTSIDE_SESSION')
    durable.private_file(path)
    raw = inv.read(path, 65536)
    doc = durable.decode(raw)
    inv.verify_seal(doc, expected_receipt)
    context = _context(store)
    fields = {'previous_sha256','next_sha256','next_generation','reviews_sha256','supports_sha256','sha256'}
    inv.need(set(doc) == set(context) | fields and all(doc[k] == v for k,v in context.items()), 'INTENT_CONTEXT')
    for k in ('previous_sha256','next_sha256','reviews_sha256','supports_sha256'):
        risk.pin(doc[k])
    inv.need(doc['previous_sha256'] != doc['next_sha256'] and type(doc['next_generation']) is int and
             1 <= doc['next_generation'] < durable.MAX_GENERATIONS, 'INTENT_GENERATION')
    return doc


def reconcile(store, path, expected_receipt):
    doc = load(store, path, expected_receipt)
    status = store.reconcile_append(doc['previous_sha256'], doc['next_sha256'])
    head = doc['next_sha256'] if status == 'COMMITTED' else doc['previous_sha256']
    state = store.status(head)
    inv.need(state['generation'] == doc['next_generation'] - (status == 'NOT_COMMITTED'), 'INTENT_GENERATION')
    return status


def confirm(store, path, expected_receipt, reviews, supports):
    """Explicit confirmation, no automatic retries; native CAS remains authoritative."""
    doc = load(store, path, expected_receipt)
    inv.need(_inputs(reviews, supports) == (doc['reviews_sha256'], doc['supports_sha256']), 'INTENT_INPUT_CHANGED')
    inv.need(reconcile(store, path, expected_receipt) == 'NOT_COMMITTED', 'INTENT_ALREADY_COMMITTED')
    return store.append(doc['previous_sha256'], reviews, supports, expected_next=doc['next_sha256'])
