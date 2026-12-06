"""P14-R27: A4 en proyeccion sintetica; eleccion exacta, NUNCA despacho.

A4 de la tesis: cand = estado PENDIENTE y guardia VERDADERO y
aplicable, clave (-PA, precedencia, servicio, caso). Este contrato no publica
un estado A9: el valor escogido es solo una prueba de logica de seleccion.
"""
from __future__ import annotations

from fractions import Fraction
import hashlib
import json
import re
from typing import Any

FORMAT = 'ardrec-p14-r27-a4-development-selection-v2'
LEGACY_FORMAT = 'ardrec-p14-r27-a4-development-selection-v1'
PRECEDENCE_MIN = 1
PRECEDENCE_MAX = 4
LEGACY_PRECEDENCE_MIN = 0
LEGACY_PRECEDENCE_MAX = 1023

def valid_precedence(value: Any) -> bool:
    return type(value) is int and PRECEDENCE_MIN <= value <= PRECEDENCE_MAX
SOURCE = 'SYNTHETIC_PROJECTION_ONLY'
CANON_RAT = re.compile(r'(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*)?\Z', re.ASCII)
IDENT = re.compile(r'[A-Z][A-Z0-9_]{0,63}\Z', re.ASCII)
MAX_BYTES = 65536


class SelectionError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def need(ok: bool, code: str) -> None:
    if not ok:
        raise SelectionError(code)


def canon(obj: Any, *, max_bytes: int = MAX_BYTES) -> bytes:
    try:
        b = json.dumps(obj, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=True, allow_nan=False).encode('ascii')
    except (ValueError, TypeError, OverflowError, UnicodeError, RecursionError) as e:
        raise SelectionError('serialization') from e
    need(len(b) <= max_bytes, 'too_large')
    return b


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def rational(value: Any) -> Fraction:
    need(type(value) is str and len(value) < 81 and CANON_RAT.fullmatch(value) is not None,
         'rational_not_canonical')
    try:
        p = Fraction(value)
    except (ZeroDivisionError, ValueError) as e:
        raise SelectionError('rational_invalid') from e
    need(Fraction(0) <= p <= Fraction(1) and str(p) == value,
         'rational_out_of_range_or_noncanonical')
    return p


def _rank_key(priority, precedence, service, case):
    return (-priority, precedence, service, case)


def select_projected(candidates, session_sha256, *, retained=False):
    """A4 model projection with explicit PA, case state and execution ceiling.

    Inputs are declared model facts, not verified native state or authority.
    Never reserves attempts, dispatches, closes services or publishes A9.
    """
    # Retained native v1 is a distinct, deliberately non-promoting scope.
    # Unknown PA and precedence are not substituted with zero or a default.
    need(type(retained) is bool, 'retained_scope_invalid')
    need(type(candidates) is list and len(candidates) <= (4096 if retained else 64), 'candidates_invalid')
    need(type(session_sha256) is str and re.fullmatch(r'[a-f0-9]{64}', session_sha256) is not None,
         'session_binding_invalid')
    expected = {'service','case','priority','precedence','service_state','case_state',
                'guard','executions','limit'}
    phases = ('PREPARADO','PENDIENTE','ACTIVO','VALIDACION','ACTUALIZADO','PAUSADO','CERRADO','DETENIDO')
    seen = set()
    rows = []
    eligible = []
    for item in candidates:
        need(type(item) is dict and set(item) == expected, 'candidate_schema')
        sid, cid = item['service'], item['case']
        identifier = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z', re.ASCII) if retained else IDENT
        need(type(sid) is str and identifier.fullmatch(sid) is not None and
             type(cid) is str and identifier.fullmatch(cid) is not None, 'candidate_id')
        need((sid,cid) not in seen, 'duplicate_candidate')
        seen.add((sid,cid))
        need(type(item['service_state']) is str and item['service_state'] in phases, 'phase_invalid')
        need(type(item['case_state']) is str and item['case_state'] in ('PENDIENTE','BLOQUEADO'), 'case_state_invalid')
        guard = item['guard']
        need(type(guard) is bool or (type(guard) is str and guard == 'ND'), 'guard_invalid')
        need(valid_precedence(item['precedence']) or (retained and item['precedence'] is None),
             'precedence_invalid')
        if retained:
            need(guard is False and item['priority'] is None, 'retained_promotion')
        executions, limit = item['executions'], item['limit']
        need(type(executions) is int and type(limit) is int and 0 <= executions <= limit <= 2**63-1,
             'execution_ceiling_invalid')
        priority = None if retained else rational(item['priority'])
        blockers = []
        if item['service_state'] != 'PENDIENTE': blockers.append('STATE_NOT_PENDING')
        if item['case_state'] != 'PENDIENTE': blockers.append('CASE_NOT_PENDING')
        if guard is not True: blockers.append('GUARD_NOT_TRUE')
        if executions >= limit: blockers.append('CASE_CEILING_REACHED')
        if priority is None: blockers.append('PRIORITY_NOT_EVALUATED')
        if item['precedence'] is None: blockers.append('PRECEDENCE_NOT_DETERMINED')
        row = {**item, 'eligible': not blockers, 'blockers': blockers}
        rows.append(row)
        if not blockers:
            eligible.append((_rank_key(priority,item['precedence'],sid,cid),row))
    rows.sort(key=lambda x:(x['service'],x['case']))
    eligible.sort(key=lambda pair:pair[0])
    selected = None if not eligible else {k:eligible[0][1][k] for k in ('service','case','priority','precedence')}
    report = {'schema':'ardrec-al06-a4-projected-selection-v1', 'source_kind':SOURCE,
              'session_sha256':session_sha256, 'candidates':rows, 'eligible_count':len(eligible),
              'selected':selected, 'selection_is_operational':False, 'operational_dispatch':False,
              'published_generation':None, 'p8_operational':'NO-GO'}
    if retained:
        report.update(schema='ardrec-al06-a4-retained-selection-v2',
                      source_kind='RETAINED_NATIVE_PROJECTION_ONLY')
    report['sha256'] = sha(canon(report, max_bytes=2*1024*1024 if retained else MAX_BYTES))
    return report


def verify_projected_selection(report, candidates, session_sha256, *, retained=False):
    need(type(report) is dict, 'report_invalid')
    limit = 2*1024*1024 if retained else MAX_BYTES
    need(canon(report, max_bytes=limit) == canon(select_projected(candidates, session_sha256, retained=retained),
         max_bytes=limit), 'report_not_reproducible')
    return True


def _select_development(candidates: list[dict[str, Any]],
                       session_sha256: str, *, weights: tuple[str, str, str] =
                       ('1/3', '1/3', '1/3'),
                       precedence_min: int, precedence_max: int,
                       schema: str) -> dict[str, Any]:
    """No ejecuta comandos. Independiente del orden de entrada."""
    need(type(candidates) is list and len(candidates) <= 64, 'candidates_invalid')
    need(type(session_sha256) is str and re.fullmatch(r'[a-f0-9]{64}', session_sha256) is not None,
         'session_binding_invalid')
    need(type(weights) is tuple and len(weights) == 3, 'weights_invalid')
    ww = tuple(rational(w) for w in weights)
    need(all(w > 0 for w in ww) and sum(ww) == 1, 'weights_not_positive_simplex')
    keys: set[tuple[str, str]] = set()
    rows = []
    eligible = []
    expected = {'service_id', 'case_id', 'phase', 'guard', 'applicable',
                'precedence', 'initial_risk', 'evidence', 'criticality'}
    for item in candidates:
        need(type(item) is dict and set(item) == expected, 'candidate_schema')
        sid, cid = item['service_id'], item['case_id']
        need(type(sid) is str and IDENT.fullmatch(sid) is not None and
             type(cid) is str and IDENT.fullmatch(cid) is not None, 'candidate_id')
        key = sid, cid
        need(key not in keys, 'duplicate_candidate')
        keys.add(key)
        need(item['phase'] in ('PREPARADO', 'PENDIENTE', 'ACTIVO', 'VALIDACION',
                               'ACTUALIZADO', 'PAUSADO', 'CERRADO', 'DETENIDO') and
             type(item['phase']) is str, 'phase_invalid')
        need(type(item['guard']) is str and item['guard'] in ('VERDADERO','FALSO','ND'),
             'guard_invalid')
        need(type(item['applicable']) is bool, 'applicable_invalid')
        need(type(item['precedence']) is int and
             precedence_min <= item['precedence'] <= precedence_max,
             'precedence_invalid')
        r0, e, cn = (rational(item[k]) for k in
                     ('initial_risk', 'evidence', 'criticality'))
        priority = ww[0]*r0 + ww[1]*e + ww[2]*cn
        reason = ('STATE_NOT_PENDING' if item['phase'] != 'PENDIENTE' else
                  'GUARD_NOT_TRUE' if item['guard'] != 'VERDADERO' else
                  'CASE_NOT_APPLICABLE' if not item['applicable'] else None)
        row = {'service_id':sid, 'case_id':cid, 'priority':str(priority),
               'precedence':item['precedence'], 'eligible':reason is None,
               'blocker':reason}
        rows.append(row)
        if reason is None:
            eligible.append((_rank_key(priority, item['precedence'], sid, cid), row))
    rows.sort(key=lambda x:(x['service_id'],x['case_id']))
    eligible.sort(key=lambda pair: pair[0])
    winner = eligible[0][1] if eligible else None
    maxp = Fraction(winner['priority']) if winner is not None else None
    tie = sum(Fraction(c['priority']) == maxp for _,c in eligible) if winner else 0
    doc: dict[str,Any] = {
        'schema':schema, 'source_kind':SOURCE,
        'session_sha256':session_sha256, 'weights':list(weights),
        'candidates':rows, 'eligible_count':len(eligible),
        'selected':None if winner is None else {
            'service_id':winner['service_id'], 'case_id':winner['case_id'],
            'priority':winner['priority'], 'precedence':winner['precedence']},
        'maximum_priority_ties':tie, 'selection_is_operational':False,
        'operational_dispatch':False, 'p8_operational':'NO-GO',
        'published_generation':None,
    }
    doc['sha256'] = sha(canon(doc))
    return doc


def select_development(candidates: list[dict[str, Any]],
                       session_sha256: str, *, weights: tuple[str, str, str] =
                       ('1/3', '1/3', '1/3')) -> dict[str, Any]:
    """Selector A4 vigente: precedencia operacional 1..4."""
    return _select_development(
        candidates, session_sha256, weights=weights,
        precedence_min=PRECEDENCE_MIN,
        precedence_max=PRECEDENCE_MAX,
        schema=FORMAT,
    )


def verify_selection(doc: dict[str, Any], candidates: list[dict[str, Any]]) -> bool:
    need(type(doc) is dict and type(doc.get('sha256')) is str, 'report_invalid')
    claimed = doc['sha256']
    need(sha(canon({k:v for k,v in doc.items() if k!='sha256'})) == claimed,
         'report_digest_invalid')
    schema = doc.get('schema')
    need(schema in (FORMAT, LEGACY_FORMAT), 'report_schema_invalid')
    if schema == FORMAT:
        precedence_min, precedence_max = PRECEDENCE_MIN, PRECEDENCE_MAX
    else:
        precedence_min, precedence_max = LEGACY_PRECEDENCE_MIN, LEGACY_PRECEDENCE_MAX
    expected = _select_development(
        candidates, doc['session_sha256'],
        weights=tuple(doc['weights']),
        precedence_min=precedence_min,
        precedence_max=precedence_max,
        schema=schema,
    )
    need(canon(doc)==canon(expected), 'report_not_reproducible')
    return True
