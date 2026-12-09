"""A10: native A1/A2 readback of a frozen, unauthorized DEV preparation.

ES: no crea HEAD, no concede autoridad, no reserva ni ejecuta.
EN: no HEAD creation, authority, reservation or dispatch.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from ardrec.analytics.exact_preview import canonical, digest
from ardrec.coordination import e3_characterization_contract as characterization
from ardrec.coordination import prospective_dev_a3 as a3
from ardrec.coordination.native_dev_query import rebuild, read_private, private_dir
from ardrec.evidence.native_evidence_provenance import validate_catalog
from ardrec.initialization.integrated_preview import assemble_integrated_preview
from ardrec.persistence import codec
from ardrec.rules.kernel import evaluate
from ardrec.state import GlobalState, InvocationPhase, ServicePhase, Truth
from ardrec.experiments.r382_profile_replay import parse

SCHEMA = 'ardrec-dev-prepared-native-view-v1'
FILES = {'configuration': 'configuration.json', 'catalog': 'catalog.json',
         'binding': 'characterization-binding.json', 'rules': 'rules.json',
         'initial': 'initial.json', 'dependencies': 'dependencies.json',
         'controls': 'controls.json', 'integrated': 'integrated.json',
         'state': 'state-preview.json'}
PROTOCOLS = ('SSH', 'FTP', 'SMB')


def need(ok, code):
    if not ok:
        raise ValueError('D05C_' + code)


def replay(documents, *, configuration_sha256, catalog_sha256, binding_sha256):
    """Rebuild native objects, correlate identities and refuse authority promotion.

    The three pins must be obtained from retained custody, not generated from
    the files being reviewed. This view is not a signature or runtime permit.
    """
    need(type(documents) is dict and set(documents) == set(FILES), 'DOCUMENT_SET')
    need(digest(documents['configuration']) == configuration_sha256, 'CONFIG_PIN')
    catalog, catalog_index = validate_catalog(documents['catalog'], catalog_sha256)
    need(catalog['configuration_sha256'] == configuration_sha256, 'CATALOG_CONFIG')
    binding = documents['binding']
    need(digest(binding) == binding_sha256, 'BINDING_PIN')
    sources = rebuild({**{k: documents[k] for k in ('rules', 'initial', 'dependencies', 'controls')},
                       'binding': binding, 'expected_binding_sha256': binding_sha256,
                       'catalog': catalog, 'expected_catalog_sha256': catalog_sha256})
    for name in ('rules', 'initial', 'dependencies', 'controls'):
        need(sources[name].source == canonical(documents[name]), 'SOURCE_CANONICAL_' + name.upper())
    integrated = assemble_integrated_preview(*(sources[k] for k in ('rules', 'initial', 'dependencies', 'controls')))
    need(integrated.source == canonical(documents['integrated']), 'INTEGRATED_MISMATCH')
    ratings = characterization.validate_binding(binding, binding_sha256, integrated, catalog)
    forward, _ = characterization.validate_case_bindings(binding, integrated)
    need({(sid, native) for (sid, _), native in forward.items()} == set(catalog_index), 'CATALOG_CASE_SCOPE')
    state = codec.unpack(documents['state'])
    need(type(state) is GlobalState and state.authority is Truth.FALSO and
         state.invocation is InvocationPhase.EN_CURSO and not state.simulation and
         not state.attempts and state.confirmed.generation == 0 and
         state.services == state.confirmed.services and not state.confirmed.incorporated_events and
         'authority_unverified' in state.dispatch_blockers, 'STATE_BOUNDARY')
    need(state.confirmed.configuration_sha256 == configuration_sha256 and
         state.confirmed.record_id == catalog['record_id'] and
         state.execution_id == catalog['execution_id'], 'STATE_IDENTITY')
    units = {u.service_id: u for u in integrated.units}
    need(set(units) == {s.service_scenario_id for s in state.services} and
         all(s.phase is ServicePhase.PREPARADO and not s.local_trace for s in state.services), 'STATE_SERVICE_SCOPE')
    need(len(units) == 3 and {u.protocol for u in units.values()} == set(PROTOCOLS), 'PROTOCOL_SCOPE')
    rows = []
    for u in sorted(units.values(), key=lambda u: PROTOCOLS.index(u.protocol)):
        need(len(u.cases) == 1 and u.cases[0][1] in (1, 2), 'DECLARED_CEILING')
        case = u.cases[0][0]
        # No runtime environment is manufactured. A1 is evaluated only when
        # its declared table requires no runtime fields.
        rule = sources['rules'].evaluate_service(u.service_id, {}) if not documents['rules']['fields'] else None
        facts = {name: 'ND' for name in a3.FACTS}
        facts['physical_authority'] = state.authority.value
        decision = a3.gate_model(facts, Truth, evaluate)
        need(decision['combined_guard'] == 'FALSO' and not decision['dispatch_allowed'], 'A3_BOUNDARY')
        rating = ratings[u.service_id]
        rows.append({'protocol': u.protocol, 'service_scenario_id': u.service_id,
                     'case_id': forward[(u.service_id, case)], 'phase': 'PREPARADO',
                     'ratings_declared': {k: rating['ordinal_source'][k] for k in sorted(characterization.ORDINAL_FIELDS)},
                     'initial_risk': rating['initial_risk'], 'normalized_criticality': rating['normalized_criticality'],
                     'a1_table': rule.status.value if rule else 'ND',
                     'a1_evaluations': [[k, v.value] for k, v in rule.evaluations] if rule else [],
                     'a3_facts': facts, 'a3_decision': decision,
                     'a4': 'NOT_OPERATIONALLY_ELIGIBLE', 'declared_attempt_ceiling': u.cases[0][1],
                     'prospective_policy_ceiling': 1, 'ceiling_compatible': u.cases[0][1] == 1,
                     'attempts_in_preview': len(state.attempts), 'a6': 'ND', 'confirmed_rf': None})
    report = {'schema': SCHEMA, 'scope': 'FROZEN_PREPARATION_NOT_LIVE',
              'configuration_sha256': configuration_sha256, 'catalog_sha256': catalog_sha256,
              'binding_sha256': binding_sha256, 'integrated_sha256': integrated.sha256,
              'state_preview_sha256': digest(documents['state']), 'services': rows,
              'semantic_ratings_accredited': 0, 'native_head_created': False,
              'authority': state.authority.value, 'dispatch_allowed': False,
              'prospective_budget_granted': False, 'a9': 'NOT_PUBLISHED', 'p8': 'NO-GO'}
    return {**report, 'sha256': digest(report)}


def load(root, **pins):
    """Read private non-symlink files with the existing A10 reader."""
    need(os.geteuid() != 0, 'ROOT_FORBIDDEN')
    root = private_dir(Path(root))
    docs = {}
    for key, filename in FILES.items():
        raw = read_private(root / filename, 2 * 1024 * 1024)
        doc = parse(raw)
        need(type(doc) is dict and canonical(doc) == raw, 'DOCUMENT_CANONICAL_' + key.upper())
        docs[key] = doc
    return replay(docs, **pins)


def text(report):
    lines = ['ARDREC R36.2 / PREPARACION CONGELADA / NO LIVE FISICO',
             'CONFIG=' + report['configuration_sha256'], 'VIEW_SHA256=' + report['sha256']]
    for row in report['services']:
        lines.append(f"{row['protocol']} | {row['phase']} | R0={row['initial_risk']} CN={row['normalized_criticality']} | A3={row['a3_decision']['combined_guard']} | techo={row['declared_attempt_ceiling']}/1 | A5=NO GRANT | A6=ND RF=ND")
    lines.append('SEMANTICA=0/18 | HEAD=NOT_CREATED | A9=NOT_PUBLISHED | P8=NO-GO')
    return '\n'.join(lines) + '\n'


def detail(report, selected, protocol, tab):
    row = next(s for s in report['services'] if s['protocol'] == protocol.upper())
    common = ['ORIGEN: PREPARACION CONGELADA / NO LIVE FISICO', 'VIEW_SHA256=' + report['sha256'],
              'CONFIG=' + report['configuration_sha256'], 'SERVICIO: ' + row['protocol'],
              'ESTADO: PREPARADO (vista, no generacion publicada)']
    if tab == 'ayuda':
        return common + ['[s] servicio | [1-9/0] algoritmo | [j] JSON | [q] salir', 'No se inicia ninguna operacion fisica.']
    if tab == 'json':
        return common + json.dumps(report, ensure_ascii=True, sort_keys=True, indent=2).splitlines()
    if tab == 'a1a2' or selected in (0, 1):
        return common + ['Valoraciones declaradas; semantica pendiente:', *[f'{k}: {v}' for k, v in row['ratings_declared'].items()],
                         'R0=' + row['initial_risk'], 'CN=' + row['normalized_criticality'],
                         'A1 tabla=' + row['a1_table'], *[f'{k}: {v}' for k, v in row['a1_evaluations']]]
    if selected == 2:
        return common + [f'{k}: {v}' for k, v in row['a3_facts'].items()] + ['BLOQUEO: A3=' + row['a3_decision']['combined_guard']]
    if selected in (3, 4):
        return common + ['BLOQUEO: sin seleccion operacional ni reserva', f"Techo nativo: {row['declared_attempt_ceiling']} | maximo prospectivo: 1 (no presupuesto)",
                         'Compatibilidad de techo: ' + ('SI' if row['ceiling_compatible'] else 'NO')]
    return common + ['BLOQUEO: A6=ND | RF=ND | A9=NOT_PUBLISHED', 'No hay eventos de protocolo de esta campana.']


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', required=True, type=Path)
    for name in ('configuration', 'catalog', 'binding'):
        ap.add_argument('--' + name + '-sha256', required=True)
    mode = ap.add_mutually_exclusive_group(required=True)
    for name in ('texto', 'json', 'tui'):
        mode.add_argument('--' + name, action='store_true')
    args = ap.parse_args(argv)
    try:
        report = load(args.root, configuration_sha256=args.configuration_sha256,
                      catalog_sha256=args.catalog_sha256, binding_sha256=args.binding_sha256)
        if args.tui:
            from ardrec.coordination.r36_readonly_dashboard import run_tui
            run_tui({}, prepared_report=report)
        elif args.json:
            print(canonical(report).decode('ascii'))
        else:
            sys.stdout.write(text(report))
        return 0
    except (ValueError, OSError, RuntimeError, KeyError, TypeError) as exc:
        print('D05C_PREPARED_VIEW=BLOCKED:' + type(exc).__name__, file=sys.stderr)
        return 2
