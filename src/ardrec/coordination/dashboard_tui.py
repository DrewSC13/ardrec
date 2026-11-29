"""P14-R38: monitor TUI curses de solo lectura para el reporte A1-A10.

No ejecuta pruebas, no consulta máquinas ni fuentes externas y no persiste nada.
El tablero usa exclusivamente un reporte de desarrollo previamente verificado.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import json
import re
import sys
import textwrap
from typing import Any

from ardrec.persistence.codec import canonical, digest

DURABLE_VIEW_SCHEMA = 'ardrec-p14-r691-r69-durable-r38-view-v1'


class DashboardError(ValueError):
    """El reporte o la navegación del monitor no son admisibles."""


@dataclass(frozen=True)
class DashboardState:
    selected: int = 0
    compact: bool = False
    help_open: bool = False
    show_summary: bool = True
    search_active: bool = False
    query: str = ''
    filter_mode: str = 'ALL'  # ALL / PENDING
    focus: str = 'STAGES'  # STAGES / DETAIL / SUMMARY
    scroll: int = 0
    # R120: segunda dimensión local de navegación, independiente de las etapas.
    view_mode: str = 'ALGORITHMS'  # ALGORITHMS / SERVICES
    service_selected: int = 0  # SSH / FTP / SMB
    family_selected: int = 0   # 0..7/8 en el catálogo fijado


def validate_dashboard_report(report: dict[str, Any]) -> None:
    """Fallida-cerrada ante falsas afirmaciones; no recalcula verdad técnica."""
    if type(report) is not dict or type(report.get('a10')) is not dict:
        raise DashboardError('report_schema_invalid')
    stages = report['a10'].get('stages')
    if (type(stages) is not list or len(stages) != 10 or
            [x.get('algorithm') for x in stages if type(x) is dict] !=
            [f'A{i}' for i in range(1, 11)]):
        raise DashboardError('stages_incomplete_or_unordered')
    if any(type(x) is not dict or
           not all(type(x.get(k)) is str for k in ('algorithm', 'source', 'status', 'detail'))
           for x in stages):
        raise DashboardError('stage_fields_invalid')
    if (report.get('p8_operational') != 'NO-GO' or
            report.get('operational_dispatch') is not False or
            report.get('vm_checks_executed') is not False or
            report.get('final_risk') is not None or
            type(report.get('a9')) is not dict or
            report['a9'].get('published_generation') is not None):
        raise DashboardError('false_operational_authority')
    if type(report.get('session_id')) is not str or not report['session_id']:
        raise DashboardError('session_missing')
    if type(report.get('sha256')) is not str or not re.fullmatch(r'[0-9a-f]{64}', report['sha256']):
        raise DashboardError('report_digest_missing')
    if 'r71_shadow' in report:
        d = report['r71_shadow']
        hashes = ('r70_receipt_sha256', 'r70_head_sha256',
                  'r70_snapshot_sha256', 'a4_sha256',
                  'a5_event_head_sha256', 'a5_review_sha256',
                  'a7_oracle_sha256')
        if (report.get('schema') != 'ardrec-p14-r71-shadow-r38-v1' or
            report.get('source_kind') != 'R71_LOCAL_BENIGN_WITH_SHADOW_SELECTION' or
            'r70_safe' in report or 'r69_durable' in report or
            type(d) is not dict or type(d.get('r70_generation')) is not int or
            d['r70_generation'] != 1 or
            any(type(d.get(k)) is not str or
                re.fullmatch(r'[0-9a-f]{64}', d[k]) is None for k in hashes) or
            d.get('a4_selected') != {
                'service_id':'SSH_DEV','case_id':'CASE_REFERENCE',
                'priority':'1/4','precedence':10} or
            d.get('a5_request') != 'r27.dev_tutor_001.ssh_case_reference' or
            d.get('a7_hypothetical_rf') != '5/12' or
            type(d.get('a1_decisions')) is not dict or
            set(d['a1_decisions']) != {u['service_id'] for u in report.get('r26_units',[])} or
            report.get('r27',{}).get('selected_actual') is not None or
            report['r27'].get('selected_hypothetical') != d['a4_selected'] or
            report['r27'].get('a5_state') != 'RECORDED_LIMITED_LOCAL_BENIGN' or
            type(report['r27'].get('a5_start_count')) is not int or
            report['r27']['a5_start_count'] != 1 or
            report['r27'].get('a6_classification') != 'ND' or
            report.get('a7',{}).get('hypothetical_rf') != '5/12' or
            report['a7'].get('confirmed_rf') is not None or
            report.get('a8',{}).get('applied_transition') != 'DETENER_R70_UNCHANGED' or
            report['a9'].get('structural_analytical_generation') != 1 or
            report['a9'].get('technical_generation_published') is not False or
            report['a9'].get('receipt_sha256') != report.get('session_sha256') or
            [x['status'] for x in stages] != [
                'R68_GEN0_REPLAY','R70_GEN1_FROZEN','SHADOW_TRUE_NO_GO',
                'SHADOW_SSH_SELECTED','LOCAL_BENIGN_ONE_START',
                'ND_NOT_VM_EVIDENCE','HYPOTHETICAL_5_12','R70_STOP_UNCHANGED',
                'GEN1_NO_NEW_PUBLICATION','R38_READ_ONLY_SHADOW'] or
            report.get('sha256') != digest(canonical({
                k:v for k,v in report.items() if k != 'sha256'}))):
            raise DashboardError('invalid_r71_shadow_binding')
    if 'r70_safe' in report:
        r70 = report['r70_safe']
        hashes = ('configuration_sha256', 'r69_receipt_sha256',
                  'original_head_sha256', 'store_head_sha256', 'analytical_snapshot_sha256')
        if (report.get('schema') != 'ardrec-p14-r70-r38-safe-analytical-view-v1' or
                report.get('source_kind') != 'SYNTHETIC_R70_ANALYTICAL_NO_DISPATCH' or
                type(r70) is not dict or type(r70.get('generation')) is not int or
                r70['generation'] != 1 or r70.get('original_generation') != 0 or
                r70.get('analytical_validation') != 'structural_only' or
                r70.get('store_recovery_action') != 'NONE' or
                any(type(r70.get(k)) is not str or
                    not re.fullmatch(r'[0-9a-f]{64}', r70[k]) for k in hashes) or
                report['a9'].get('structural_analytical_generation') != 1 or
                report['a9'].get('technical_generation_published') is not False or
                report['a9'].get('receipt_sha256') != report['session_sha256'] or
                report['r27'].get('a5_state') != 'NO_ATTEMPT' or
                report['r27'].get('a5_start_count') != 0 or
                report['r27'].get('a6_classification') != 'ND' or
                report['a8'].get('applied_transition') != 'DETENER' or
                report['a7'].get('confirmed_rf') is not None or
                [x['status'] for x in stages] != [
                    'R68_CONFIRMED_GEN0','INITIALIZED_GEN0','DEV_DISPATCH_BLOCKED',
                    'NO_ELIGIBLE_CANDIDATE','NO_ATTEMPT_NO_START',
                    'ND_NO_TECH_EVIDENCE','RF_ND_NO_EVIDENCE','DEV_STOP_APPLIED',
                    'STRUCTURAL_GEN1_ONLY','R38_READ_ONLY_GEN1'] or
                type(r70.get('a1_decisions')) is not dict or
                set(r70['a1_decisions']) != {
                    unit['service_id'] for unit in report.get('r26_units', [])} or
                report.get('sha256') != digest(canonical({
                    k:v for k,v in report.items() if k != 'sha256'}))):
            raise DashboardError('invalid_r70_safe_binding')
    if 'r69_durable' in report:
        anchored = report['r69_durable']
        if (report.get('schema') != DURABLE_VIEW_SCHEMA or
                type(anchored) is not dict or
                anchored.get('generation') != 0 or
                type(anchored.get('generation')) is not int or
                anchored.get('a9_initialization_durable') is not True or
                anchored.get('a9_subsequent_publication_attested') is not False or
                anchored.get('store_recovery_action') != 'NONE' or
                report['a9'].get('technical_generation_published') is not False or
                report.get('source_kind') != 'SYNTHETIC_FIXTURE_R69_DURABLE_ONLY' or
                report['a10']['stages'][8]['status'] != 'INITIAL_GEN0_ONLY' or
                type(anchored.get('a1_decisions')) is not dict or
                set(anchored['a1_decisions']) !=
                {u['service_id'] for u in report.get('r26_units', [])} or
                any(type(anchored.get(x)) is not str or
                    not re.fullmatch(r'[0-9a-f]{64}', anchored[x]) for x in
                    ('configuration_sha256', 'rules_sha256',
                     'store_head_sha256', 'receipt_sha256')) or
                anchored.get('receipt_sha256') != report.get('session_sha256') or
                anchored.get('receipt_sha256') != report['a9'].get('receipt_sha256') or
                report.get('sha256') != digest(canonical({
                    k: v for k, v in report.items() if k != 'sha256'
                }))):
            raise DashboardError('invalid_durable_view_binding')
    if 'r119_live' in report or report.get('schema') == 'ARDREC-R119-LIVE-READONLY-A1-A10-VIEW-v1':
        try:
            from ardrec.coordination.r119_live_inspection import verify_view
            verify_view(report)
        except (ValueError, TypeError, KeyError) as exc:
            raise DashboardError('invalid_r119_live_source') from exc
    if 'a6_import' in report:
        imp = report['a6_import']
        if (type(imp) is not dict or imp.get('admission') != 'ACCEPTED_FOR_DOCUMENTARY_REVIEW' or
                imp.get('classification') != 'ND' or
                report['a10']['stages'][5]['status'] != 'ND_DOCUMENTARY_ACCEPTED'):
            raise DashboardError('import_authority_or_binding_invalid')


def _short(value: Any, length: int = 14) -> str:
    s = 'ND' if value is None else str(value)
    return s if len(s) <= length else s[:length] + '..'


def _flat(value: Any) -> str:
    if value is None:
        return 'NINGUNO'
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'))
    return str(value)


def _filter_match(stage: dict[str, str], index: int, state: DashboardState) -> bool:
    if state.filter_mode == 'PENDING' and index not in (2, 4, 5, 6, 7, 8):
        return False
    if state.query and state.query.casefold() not in ' '.join((
            stage['algorithm'], stage['status'], stage['source'], stage['detail'])).casefold():
        return False
    return True


def visible_indices(report: dict[str, Any], state: DashboardState) -> tuple[int, ...]:
    validate_dashboard_report(report)
    return tuple(i for i, stage in enumerate(report['a10']['stages'])
                 if _filter_match(stage, i, state))


def _navigate_visible(report: dict[str, Any], state: DashboardState, delta: int) -> DashboardState:
    vis = visible_indices(report, state)
    if not vis:
        return state
    if state.selected not in vis:
        return replace(state, selected=vis[0], scroll=0)
    index = vis.index(state.selected)
    return replace(state, selected=vis[(index + delta) % len(vis)], scroll=0)


SERVICE_ORDER = ('ssh', 'ftp', 'smb')


def _services_enabled(report: dict[str, Any]) -> bool:
    return ('r119_live' in report and
            type(report['r119_live'].get('catalog')) is dict)


def _service_navigation(report: dict[str, Any], state: DashboardState, key: str) -> DashboardState:
    if key in ('UP', 'k', 'DOWN', 'j'):
        if state.focus == 'DETAIL':
            delta = -1 if key in ('UP', 'k') else 1
            return replace(state, scroll=max(0, state.scroll + delta))
        delta = -1 if key in ('UP', 'k') else 1
        return replace(state, service_selected=(state.service_selected + delta) % 3,
                       family_selected=0, scroll=0)
    if key in ('1', '2', '3'):
        return replace(state, service_selected=int(key)-1, family_selected=0, scroll=0)
    if key in ('LEFT', 'h', 'p', '[', 'RIGHT', 'l', 'n', ']'):
        service = SERVICE_ORDER[state.service_selected]
        count = len(report['r119_live']['catalog']['families'][service])
        delta = -1 if key in ('LEFT', 'h', 'p', '[') else 1
        return replace(state, family_selected=(state.family_selected+delta) % count,
                       scroll=0)
    if key in ('F2', 'c'):
        return replace(state, compact=not state.compact, scroll=0)
    if key in ('F5', 's'):
        return replace(state, show_summary=not state.show_summary)
    if key == 'TAB':
        focuses = ('STAGES', 'DETAIL', 'SUMMARY')
        return replace(state, focus=focuses[(focuses.index(state.focus) + 1) % 3])
    if key == 'd':
        return replace(state, compact=False, show_summary=False, focus='DETAIL')
    if key in ('g', 'G'):
        return replace(state, family_selected=0 if key == 'g' else
                       len(report['r119_live']['catalog']['families'][SERVICE_ORDER[state.service_selected]])-1,
                       scroll=0)
    return state


def _service_page(report: dict[str, Any], state: DashboardState) -> tuple[list[str], list[str], list[str], str]:
    """Sólo deriva textos de la captura F5 y el catálogo P7 inmutable."""
    data = report['r119_live']
    host = data['host']
    catalog = data['catalog']
    service = SERVICE_ORDER[state.service_selected]
    families = catalog['families'][service]
    family = families[state.family_selected]
    entries = []
    for i, name in enumerate(SERVICE_ORDER):
        entries.append(('>' if i == state.service_selected else ' ') +
                       f' {name.upper():3} [{host["states"][name]}] ' +
                       str(len(catalog['families'][name])) + ' familias')
    entries += ['  ---------------------------',
                '  FAMILIAS ' + service.upper() + ' / P7 DRAFT']
    for i, item in enumerate(families):
        marker = '>' if i == state.family_selected else ' '
        entries.append(f'{marker} ' + item['id'] + ' ' + _short(item['condition_es'], 16))
    binding = host['bindings'][service]
    runner_binding = host['bindings']['runner_'+service]
    detail = [
        f'SERVICIO: {service.upper()} / VM {host["states"][service]}',
        'DEFINICION VM: ' + host['vm_definitions'][service],
        'INTERFAZ: ' + binding,
        'INTERFAZ RUNNER: ' + runner_binding,
        'RUNNER: ' + host['states']['runner'],
        'AISLAMIENTO NFT: ' + host['nft'],
        'F11: ' + host['f11_hook'],
        '',
        f'FAMILIA {state.family_selected+1}/{len(families)}: {family["id"]}',
        'TABLA TESIS: ' + family['source_table'],
        'CONDICION: ' + family['condition_es'],
        'ACCION MINIMA (DOCUMENTAL): ' + family['minimum_action_es'],
        'LIMITE INTERPRETATIVO: ' + family['interpretation_boundary_es'],
        '',
        'PRECONDICIONES DECLARADAS:',
        *[' - '+val for val in family['preconditions']],
        'SOPORTES REQUERIDOS:',
        *[' - '+val for val in family['required_supports']],
        '',
        'P7: DRAFT / NO CALIBRADO / NO EJECUTABLE',
        'A1: SIN AUTORIZACION ACTUAL PARA EL SERVICIO',
        'A4: SIN ELECCION / A5: SIN DESPACHO R120',
        'A6: ND / A7: RF ND / A9: NO PUBLICADO',
    ]
    a5 = data['a5']
    if a5 is not None and service == 'ftp':
        detail += ['', 'DIARIO FTP EXISTENTE (SOLO CANDIDATO):',
                   'CASO: ' + a5['case_id'],
                   'FAMILIA: ' + a5['family_id'],
                   'ESTADO: ' + a5['journal_status'],
                   'PROCEDENCIA FISICA: NO ACREDITADA']
    summary = ['VISTA: SERVICIOS',
               'SERVICIO: ' + service.upper(),
               'VM: ' + host['states'][service],
               'FAMILIAS P7: ' + str(len(families)),
               'ELEGIDA: ' + family['id'],
               'CATALOGO: DRAFT',
               'EJECUTABLE: NO',
               'P8: NO-GO',
               'DESPACHO: NO',
               'A6: ND', 'RF: ND',
               'A9: SIN GENERACION',
               'MODO: REPLAY/NO FRESCO' if not data['captured_fresh_for_display']
               else 'MODO: CAPTURA RECIENTE',
               'SHA CATALOGO:',
               '  '+_short(catalog['sha256'], 20)]
    return entries, detail, summary, family['id']


def handle_key(report: dict[str, Any], state: DashboardState, key: str) -> DashboardState:
    """Reductor puro: ninguna tecla ejecuta A1-A10, red, escritura o despacho."""
    validate_dashboard_report(report)
    if state.search_active:
        if key in ('ENTER', '\n'):
            new = replace(state, search_active=False, scroll=0)
        elif key == 'ESC':
            new = replace(state, search_active=False, query='')
        elif key == 'BACKSPACE':
            new = replace(state, query=state.query[:-1])
        elif len(key) == 1 and key.isprintable() and len(state.query) < 48:
            new = replace(state, query=state.query + key)
        else:
            return state
        vis = visible_indices(report, new)
        return replace(new, selected=vis[0] if vis and new.selected not in vis else new.selected)
    if key in ('?', 'F1', 'H'):
        return replace(state, help_open=not state.help_open)
    if state.help_open:
        return replace(state, help_open=False) if key in ('ESC', 'ENTER', 'q', 'Q') else state
    if key in ('F6', 'v') and _services_enabled(report):
        mode = 'SERVICES' if state.view_mode != 'SERVICES' else 'ALGORITHMS'
        return replace(state, view_mode=mode, focus='STAGES', scroll=0)
    if key == 'a' and state.view_mode == 'SERVICES':
        return replace(state, view_mode='ALGORITHMS', focus='STAGES', scroll=0)
    if state.view_mode == 'SERVICES' and _services_enabled(report):
        return _service_navigation(report, state, key)
    if key in ('UP', 'k'):
        return replace(state, scroll=max(0, state.scroll - 1)) if state.focus == 'DETAIL' else _navigate_visible(report, state, -1)
    if key in ('DOWN', 'j'):
        return replace(state, scroll=state.scroll + 1) if state.focus == 'DETAIL' else _navigate_visible(report, state, 1)
    if key in ('LEFT', 'h', 'p'):
        return _navigate_visible(report, state, -1)
    if key in ('RIGHT', 'l', 'n'):
        return _navigate_visible(report, state, 1)
    if key in ('F2', 'c'):
        return replace(state, compact=not state.compact, scroll=0)
    if key in ('F3', '/'):
        return replace(state, search_active=True, query='', focus='STAGES')
    if key in ('F4', 'f'):
        new = replace(state, filter_mode='PENDING' if state.filter_mode == 'ALL' else 'ALL', scroll=0)
        vis = visible_indices(report, new)
        return replace(new, selected=vis[0] if vis and new.selected not in vis else new.selected)
    if key in ('F5', 's'):
        return replace(state, show_summary=not state.show_summary)
    if key == 'TAB':
        focuses = ('STAGES', 'DETAIL', 'SUMMARY')
        return replace(state, focus=focuses[(focuses.index(state.focus) + 1) % 3])
    if key == 'd':
        return replace(state, compact=False, show_summary=False, focus='DETAIL')
    if key == 'g':
        vis = visible_indices(report, state)
        return replace(state, selected=vis[0], scroll=0) if vis else state
    if key == 'G':
        vis = visible_indices(report, state)
        return replace(state, selected=vis[-1], scroll=0) if vis else state
    if key in tuple('1234567890'):
        index = 9 if key == '0' else int(key) - 1
        return replace(state, selected=index, scroll=0, filter_mode='ALL', query='')
    # 'r' es solo repintado, NUNCA vuelve a ejecutar pruebas ni importa recibos.
    return state


def detail_rows(report: dict[str, Any], selected: int) -> list[str]:
    """Hechos derivados del informe inmutable, sin completar campos faltantes."""
    validate_dashboard_report(report)
    if type(selected) is not int or not 0 <= selected < 10:
        raise DashboardError('stage_out_of_range')
    stage = report['a10']['stages'][selected]
    out = [f"{stage['algorithm']} / {stage['status']}",
           f"ORIGEN: {stage['source']}", stage['detail'], '']
    if 'r119_live' in report:
        d = report['r119_live']
        host = d['host']
        if selected == 0:
            out += ['A1: NO HAY EVALUACION AUTORIZADA DE REGLAS OPERATIVAS',
                    'Sin falsear condiciones ni generar valores ND=TRUE']
        elif selected == 1:
            out += ['F5B HISTORICA / SOLO SOURCE',
                    'CIERRE: ' + d['source']['closure_sha256'],
                    'CANDIDATO: ' + d['source']['candidate_sha256'],
                    'INSTALACION VIGENTE: NO CERTIFICADA POR ESTA LECTURA']
        elif selected == 2:
            out += ['R115-F5 ESTADO REAL CAPTURADO: ' + host['lifecycle_stage'],
                    'NFT: ' + host['nft'], 'HELPER: ' + host['helper'],
                    'F11 HOOK: ' + host['f11_hook'],
                    'A3: ' + _flat(host['a3'])]
            for role in sorted(host['states']):
                out += [role.upper() + ': ' + host['states'][role] +
                        ' / VMDEF ' + host['vm_definitions'][role]]
            for binding in sorted(host['bindings']):
                out += [binding + ': ' + host['bindings'][binding]]
        elif selected == 3:
            out += ['A4: SIN ELECCION OPERACIONAL; NO HAY P8 GO',
                    'No selecciona una familia ni consume presupuesto']
        elif selected == 4:
            case = d['a5']
            if case is None:
                out += ['SIN DIARIO A5 SELECCIONADO',
                        'Ningun intento fisico se ejecuta desde esta vista']
            else:
                out += ['CASO: ' + case['case_id'],
                        'ESTADO DIARIO: ' + case['journal_status'],
                        'RESULTADO CANDIDATO: ' + case['candidate_outcome'],
                        'PROCEDENCIA FISICA: NO ACREDITADA',
                        'RESERVA SHA: ' + case['source_reservation_sha256']]
        elif selected == 5:
            out += ['A6: ND / NO SE ADMITEN SOPORTES TECNICOS',
                    'El hash y el banner FTP no acreditan origen fisico']
        elif selected == 6:
            out += ['A7: RIESGO FINAL NO CALCULADO',
                    'Ningun Rf confirmado deriva de la captura']
        elif selected == 7:
            out += ['A8: SIN TRANSICION APLICADA',
                    'Los estados de VM no son estados de observacion ARDREC']
        elif selected == 8:
            out += ['A9: NINGUNA GENERACION NUEVA PUBLICADA',
                    'La vista no escribe el estado global confirmado']
        else:
            out += ['FUENTE: ' + d['replay_mode'],
                    'CAPTURA: ' + d['captured_at_utc'],
                    'FRESCA EN INSTANTE DE CAPTURA: ' + str(d['captured_fresh_for_display']),
                    'CAPTURA SHA: ' + d['capture_sha256'],
                    'NO ES UNA AUTORIZACION OPERACIONAL',
                    'BLOQUEOS:']
            out += [' - ' + x for x in d['blockers']]
        return out
    if 'r71_shadow' in report:
        d = report['r71_shadow']
        if selected == 0:
            out += ['A1 GEN0 VERIFICADA / REPRODUCCION ORIGINAL']
            for sid, choice in sorted(d['a1_decisions'].items()):
                out += [sid + ': ' + choice['status'],
                        '  REGLA: ' + _flat(choice['rule']),
                        '  SHA R68: ' + choice['r68_sha256']]
        elif selected == 1:
            out += ['R70 GEN1 RECUPERADA / SIN MODIFICAR',
                    'HEAD R70: ' + d['r70_head_sha256'],
                    'SNAPSHOT: ' + d['r70_snapshot_sha256']]
        elif selected == 2:
            out += ['A3: GUARDA VERDADERA SOLO HIPOTETICA',
                    'AUTORIZACION OPERACIONAL: NO-GO',
                    'SIN DESPACHO A SSH / FTP / SMB']
        elif selected == 3:
            out += ['A4: SELECCION SHADOW: ' + _flat(d['a4_selected']),
                    'SHA R27: ' + d['a4_sha256'],
                    'ESTADO REAL R70: DETENIDO / NO ELEGIBLE']
        elif selected == 4:
            out += ['A5: EJECUCION BENIGNA LOCAL (NO SSH)',
                    'REQUEST: ' + d['a5_request'],
                    'UN SOLO INICIO REGISTRADO: 1',
                    'SHA EVENTOS: ' + d['a5_event_head_sha256'],
                    'SHA REVISION: ' + d['a5_review_sha256']]
        elif selected == 5:
            out += ['A6: ND / NINGUNA CONDICION TECNICA ACREDITADA',
                    'INTEGRIDAD DEL FIXTURE LOCAL NO ES VERDAD DE SERVICIO']
        elif selected == 6:
            out += ['A7: ORACULO SINTETICO (NO RESULTADO DE A5)',
                    'RF HIPOTETICO: ' + d['a7_hypothetical_rf'],
                    'RF CONFIRMADO: ND',
                    'SHA ORACULO: ' + d['a7_oracle_sha256']]
        elif selected == 7:
            out += ['A8: DETENER R70 PERMANECE CONFIRMADO',
                    'EL RECORRIDO DE SOMBRA NO REABRE LA SESION']
        elif selected == 8:
            out += ['A9: GEN1 ESTRUCTURAL RECUPERADA, NO GEN2',
                    'HEAD INMUTABLE: ' + d['r70_head_sha256']]
        else:
            out += ['A10: MONITOR R38 ORIGINAL / SOLO LECTURA',
                    'FUENTE R70: ' + d['r70_receipt_sha256'],
                    'FUENTE R71: ' + report['session_sha256'],
                    'SHA VISTA: ' + report['sha256']]
        return out
    if 'r70_safe' in report:
        d = report['r70_safe']
        if selected == 0:
            out += ['A1 R68 / GEN 0 / REPRODUCCION ORIGINAL']
            for sid, choice in sorted(d['a1_decisions'].items()):
                out += [f"{sid}: {choice['status']}",
                        '  REGLA: ' + _flat(choice['rule']),
                        '  SALIDA: ' + _flat(choice['output']),
                        '  SHA R68: ' + choice['r68_sha256'],
                        '  CONTEXTO (7): ' + _flat(choice['context'])]
        elif selected == 1:
            out += ['A2 GEN INICIAL 0 / CONFIGURACION CONGELADA',
                    'SHA CONFIG: ' + d['configuration_sha256']]
            for unit in report['r26_units']:
                out += [unit['service_id'] + ' R0=' + unit['initial_risk']]
        elif selected == 8:
            out += ['A9: GEN 1 PUBLICADA / SOLO ESTRUCTURAL DEV',
                    'GEN REF: ' + d['generation_reference'],
                    'VALIDACION: ' + d['analytical_validation'],
                    'SNAPSHOT: ' + d['analytical_snapshot_sha256'],
                    'HEAD: ' + d['store_head_sha256'],
                    'RF: ND / NO EVIDENCIA TECNICA ACREDITADA']
        elif selected == 9:
            out += ['A10: MONITOR ORIGINAL R38 / SOLO LECTURA',
                    'GEN 1 DURABLE RECUPERADA',
                    'HEAD: ' + d['store_head_sha256'],
                    'SHA VISTA: ' + report['sha256']]
        else:
            out += ['POLITICA DEV / NO DESPACHO',
                    'FUENTE: ' + stage['source'],
                    'SIN INICIO FISICO NI RF FINAL']
        return out
    if 'r69_durable' in report:
        durable = report['r69_durable']
        if selected == 0:
            out += ['A1 R68 / GEN 0 / DECISIONES REPRODUCIDAS']
            for sid, choice in sorted(durable['a1_decisions'].items()):
                out += [f"{sid}: {choice['status']}",
                        '  REGLA: ' + _flat(choice['rule']),
                        '  SALIDA: ' + _flat(choice['output']),
                        '  SHA R68: ' + choice['r68_sha256'],
                        '  CONTEXTO (7): ' + _flat(choice['context'])]
        elif selected == 1:
            out += ['GEN INICIAL: 0 / PREPARADO',
                    'REFERENCIA: ' + durable['generation_reference'],
                    'CONFIG SHA256: ' + durable['configuration_sha256'],
                    'REGLAS SHA256: ' + durable['rules_sha256']]
            for unit in report['r26_units']:
                out += [unit['service_id'] + '  R0=' + unit['initial_risk']]
        elif selected == 8:
            out += ['A9: GENERACION 0 INICIALIZADA DURABLEMENTE',
                    'PUBLICACION ANALITICA POSTERIOR: NO',
                    'HEAD SHA256: ' + durable['store_head_sha256'],
                    'RECUPERACION: ' + durable['store_recovery_action'],
                    'RECIBO R69 SHA256: ' + durable['receipt_sha256']]
        elif selected == 9:
            out += ['MONITOR ORIGINAL R38 / SOLO LECTURA',
                    'FUENTE: RECUPERACION DURABLE R69',
                    'SHA DOCUMENTO R69: ' + durable['receipt_sha256'],
                    'SHA VISTA: ' + report['sha256']]
        else:
            out += ['PENDIENTE EN ESTA RUTA R69',
                    'No equivale a la vista historica R28',
                    'SIN EJECUCION FISICA NI RF FINAL']
        return out
    if selected in (0, 1, 2):
        out += ['SERVICIOS DEV']
        for u in report.get('r26_units', []):
            out += [f"{u['protocol']}  {u['service_id']}",
                    f"  A1 {u['a1']}  A2 {u['a2']}  A3 {u['a3']}",
                    f"  R0 {u['initial_risk']} (declarado)"]
    elif selected == 3:
        r27 = report['r27']
        out += ['SELECCION CONFIRMADA: ' + _flat(r27['selected_actual']),
                'PROYECCION SINTETICA: ' + _flat(r27['selected_hypothetical']),
                'Sin autoridad de despacho']
    elif selected == 4:
        r27 = report['r27']
        out += ['INTENTO A5: ' + _flat(r27['a5_state']),
                'INICIOS RESERVADOS: ' + _flat(r27['a5_start_count']),
                'No acredita SSH, FTP o SMB']
    elif selected == 5:
        out += ['CLASIFICACION: ' + report['r27']['a6_classification']]
        if 'a6_import' in report:
            imp = report['a6_import']
            out += ['ADMISION: ' + imp['admission'],
                    'REGISTRO: ' + imp['record_id'],
                    'SERVICIO: ' + imp['service_id'],
                    'PROCEDENCIA DECLARADA: ' + imp['source_kind'],
                    'CAPTURADO: ' + imp['captured_at_utc'],
                    'CORTE AS-OF: ' + imp['review_as_of_utc'],
                    'AFIRMACION NO VALIDADA: ' + imp['observed_claim_unverified'],
                    'SHA256 SOPORTE: ' + imp['support_sha256_verified'],
                    'INTEGRIDAD DOCUMENTAL: VERIFICADA',
                    'VERDAD TECNICA: NO ACREDITADA', 'RIESGO FINAL: ND']
        else:
            out += ['IMPORTACION DEFENSIVA: NO', 'VERDAD TECNICA: NO ACREDITADA']
    elif selected == 6:
        out += ['ORACULO HIPOTETICO: ' + report['a7']['hypothetical_rf'],
                'RIESGO CONFIRMADO: ND', 'Oraculo no es Rf operativo']
    elif selected == 7:
        out += ['RECOMENDACION: ' + report['a8']['recommendation'],
                'TRANSICION REAL: NO APLICADA']
    elif selected == 8:
        out += ['RECIBO DE DESARROLLO: ' + report['a9']['receipt_sha256'],
                'DURABLE LOCAL: ' + ('SI' if report['a9']['durable_local_receipt'] else 'NO'),
                'GENERACION A9: NO PUBLICADA']
    else:
        out += ['SHA REPORTE: ' + report['sha256'],
                'SHA SESION: ' + report.get('session_sha256', 'ND'),
                'VM VERIFICADAS: NO', 'P8 OPERACIONAL: NO-GO']
    return out


def summary_rows(report: dict[str, Any]) -> list[str]:
    validate_dashboard_report(report)
    if 'r119_live' in report:
        d = report['r119_live']
        host = d['host']
        return ['FUENTE: R119 CAPTURA REAL',
                'MODO: ' + d['replay_mode'],
                'P8: NO-GO', 'DESPACHO: NO', 'RF FINAL: ND',
                'FRESCURA: ' + ('CAPTURA RECIENTE' if d['captured_fresh_for_display'] else 'REPLAY/NO FRESCA'),
                'VM RUNNER: ' + host['states']['runner'],
                'VM SSH: ' + host['states']['ssh'],
                'VM FTP: ' + host['states']['ftp'],
                'VM SMB: ' + host['states']['smb'],
                'F11/R34: ' + host['nft'],
                'A5: ' + ('CANDIDATO' if d['a5'] is not None else 'NO SELECCIONADO'),
                'A6: ND', 'A9: SIN GENERACION',
                'BLOQUEOS: ' + str(len(d['blockers'])),
                'CAPTURA SHA:', '  ' + _short(d['capture_sha256'], 20)]
    if 'r71_shadow' in report:
        d = report['r71_shadow']
        return ['SESION: ' + report['session_id'],
                'P8: NO-GO', 'DESPACHO: NO', 'RF CONFIRMADO: ND',
                'VM: NO VERIFICADAS', 'VISTAS: 10/10',
                'R70: GEN1 RECUPERADA', 'A3: SHADOW TRUE',
                'A4: SSH HIPOTETICO', 'A5: BENIGNO LOCAL 1',
                'A6: ND SIN VERDAD VM', 'A7 ORACULO: 5/12',
                'A8: DETENIDO R70', 'A9: GEN1 SIN CAMBIO',
                'TECNICA: NO',
                'SHA ORACULO:', '  ' + _short(d['a7_oracle_sha256'],20),
                'HEAD R70:', '  ' + _short(d['r70_head_sha256'],20)]
    if 'r70_safe' in report:
        d = report['r70_safe']
        return ['SESION: ' + report['session_id'],
                'P8: NO-GO', 'DESPACHO: NO', 'RF FINAL: ND',
                'VM: NO VERIFICADAS', 'VISTAS: 10/10',
                'ORIGEN: DEV SINTETICO', 'A1: GEN 0', 'A2: PREPARADO',
                'A3: NO AUTORIZADO', 'A4: SIN ELEGIBLES',
                'A5: 0 INTENTOS', 'A6/A7: ND', 'A8: DETENIDO DEV',
                'A9: GEN 1 ESTRUCTURAL', 'TECNICA: NO',
                'REPLAY: ' + d['store_recovery_action'],
                'HEAD SHA256:', '  ' + _short(d['store_head_sha256'], 20),
                'SNAPSHOT:', '  ' + _short(d['analytical_snapshot_sha256'], 20)]
    if 'r69_durable' in report:
        d = report['r69_durable']
        return [
            'SESION: ' + report['session_id'],
            'P8: NO-GO', 'DESPACHO: NO', 'RF FINAL: ND',
            'VM: NO VERIFICADAS', 'VISTAS: 10/10',
            'ORIGEN: DEV SINTETICO', 'A1 R68: GEN 0',
            'A2: PREPARADO', 'A5: NO EJECUTADO', 'A6: ND',
            'A9: GEN 0 DURABLE', 'PUBLICACION+: NO',
            'REPLAY: ' + d['store_recovery_action'],
            'HEAD SHA256:', '  ' + _short(d['store_head_sha256'], 20),
            'RECIBO R69:', '  ' + _short(d['receipt_sha256'], 20),
        ]
    return [
        'SESIÓN: ' + report['session_id'],
        'P8: NO-GO',
        'DESPACHO: NO',
        'RF FINAL: ND',
        'VM: NO VERIFICADAS',
        'VISTAS: 10/10',
        'A5: ' + _short(report['r27']['a5_state'], 17),
        'A6: ' + report['r27']['a6_classification'],
        'IMPORT A6: ' + ('DOCUMENTAL' if 'a6_import' in report else 'NO'),
        'A7 HIPOTETICO: ' + report['a7']['hypothetical_rf'],
        'A8: ' + _short(report['a8']['recommendation'], 15),
        'A9: NO PUBLICADA',
        'SHA INFORME:',
        '  ' + _short(report['sha256'], 20),
        'SHA SESION:',
        '  ' + _short(report.get('session_sha256'), 20),
    ]


def _border(width: int, title: str) -> str:
    label = ' ' + title + ' '
    if len(label) > width - 2:
        label = label[:max(0, width - 2)]
    return '+' + label + '-' * max(0, width - len(label) - 2) + '+'


def _fit(text: str, width: int) -> str:
    text = ''.join(ch if ch.isprintable() else ' ' for ch in str(text))
    return text[:max(0, width)].ljust(max(0, width))


def _panel(title: str, entries: list[str], width: int, height: int, offset: int = 0) -> list[str]:
    if width < 10 or height < 3:
        return [' ' * max(0, width) for _ in range(max(0, height))]
    result = [_border(width, title)]
    capacity = height - 2
    for line in entries[max(0, offset):max(0, offset) + capacity]:
        result.append('| ' + _fit(line, width - 4) + ' |')
    while len(result) < height - 1:
        result.append('| ' + ' ' * (width - 4) + ' |')
    result.append('+' + '-' * (width - 2) + '+')
    return result


def _wrapped(rows: list[str], width: int) -> list[str]:
    result = []
    for line in rows:
        if not line:
            result.append('')
        else:
            result.extend(textwrap.wrap(line, width=max(10, width),
                                        break_long_words=True,
                                        break_on_hyphens=False) or [''])
    return result


def documentary_lines(doc: dict[str, Any], protocol: str | None = None) -> list[str]:
    """R422 projection, never A6 admission, risk confirmation or A9 publication."""
    from ardrec.experiments import documentary_cycle as cycle
    from ardrec.experiments import r406_admin_inventory as inv
    inv.verify_seal(doc, doc['sha256'])
    inv.need(doc['schema'] == cycle.SCHEMA and
             doc['scope'] == 'READ_ONLY_DOCUMENTARY_CYCLE' and
             doc['operational_authority'] is False and doc['operational_phase'] is None and
             doc['transition'] is None and doc['executable_agenda'] is None and
             doc['baseline_closed'] == 0 and doc['confirmed_rf'] is None and
             doc['a6'] == 'ND' and doc['a9'] == 'NOT_PUBLISHED' and
             doc['p7'] == 'DRAFT_NOT_FROZEN' and doc['p8'] == 'NO-GO',
             'TUI_DOCUMENTARY_SCOPE')
    rows = doc['rows']
    inv.need(len(rows) == 54 and {r['slot_id'] for r in rows} == set(inv.SLOTS) and
             all(r['protocol'] == r['slot_id'].split('-')[0] and
                 r['confirmed_rf'] is None and r['operational_phase'] is None
                 for r in rows), 'TUI_DOCUMENTARY_UNITS')
    inv.need(protocol is None or protocol in inv.PROTOS, 'TUI_DOCUMENTARY_PROTOCOL')
    selected = [r for r in rows if protocol is None or r['protocol'] == protocol]
    missing = {d: sum(d in r['missing_ordinals'] for r in selected) for d in cycle.DIMS}
    return ['ESTUDIO R422 / SOLO DOCUMENTAL',
            f'UNIDADES ADMINISTRATIVAS: {len(selected)}',
            f'GEN DOCUMENTAL: {doc["generation"]}',
            'ORDINALES PENDIENTES: ' + str(sum(missing.values())) + '/' + str(3*len(selected)),
            'EXP/PRO/IMP: ' + '/'.join(str(missing[d]) for d in cycle.DIMS),
            'R0 CANDIDATOS: ' + str(sum(r['r0_candidate'] is not None for r in selected)),
            'R0/RF CONFIRMADOS: 0 (RF ND)',
            'A6 ND / A9 NOT_PUBLISHED / P8 NO-GO',
            'A8 DOCUMENTAL: ' + ' '.join(f'{k}:{v}' for k,v in sorted(doc['closure'].items())),
            'SESSION SHA: ' + doc['session_sha256'],
            'REPORT SHA: ' + doc['sha256']]


def render_dashboard_frame(report: dict[str, Any], state: DashboardState,
                           width: int = 120, height: int = 32, *,
                           documentary: dict[str, Any] | None = None) -> list[str]:
    """Fotograma reproducible sin curses, ideal para pruebas y captura."""
    validate_dashboard_report(report)
    width = max(24, min(int(width), 240))
    height = max(6, min(int(height), 100))
    active = report['a10']['stages'][state.selected]
    service_mode = state.view_mode == 'SERVICES' and _services_enabled(report)
    if service_mode:
        entries_s, details_s, summary_s, label_s = _service_page(report, state)
    active_label = ('SERVICIO:' + SERVICE_ORDER[state.service_selected].upper() +
                    '  FAMILIA:' + label_s) if service_mode else active['algorithm']
    title = (' ARDREC / MONITOR  ' + report['session_id'] +
             ('  [HOST REAL / SOLO LECTURA]' if 'r119_live' in report else '  [DESARROLLO]'))
    if 'r71_shadow' in report:
        title += '  [R71 SOMBRA BENIGNA]'
    if 'r70_safe' in report:
        title += '  [GEN 1 ANALITICA DEV]'
    if 'r69_durable' in report:
        title += '  [GEN 0 RECUPERADA]'
    flags = (' P8:NO-GO  DESPACHO:NO  RF:ND  VM:NO  '
             + ('A6:DOCUMENTAL' if 'a6_import' in report else 'A6:SIN IMPORTAR')
             + f"  VISTA:{active_label}")
    if 'r119_live' in report:
        mode = report['r119_live']
        flags = (' P8:NO-GO  DESPACHO:NO  RF:ND  VM:CAPTURA REAL ' +
                 ('REPLAY HISTORICO' if not mode['captured_fresh_for_display'] else 'LECTURA RECIENTE') +
                 f"  VISTA:{active_label}")
    top = [_fit(title, width), _fit(flags, width), '-' * width]
    if height < 12 or width < 46:
        warnings = ['Terminal pequena: ampliar a >=46 columnas y >=12 filas.',
                    'P8:NO-GO  DESPACHO:NO  RF:ND',
                    'q salir; no hay ejecucion operacional']
        return (top + [_fit(s, width) for s in warnings] + [' ' * width] * height)[:height]
    if state.help_open:
        rows = [
            'AYUDA / TECLAS (solo navegación)',
            'ARRIBA/ABAJO j/k  seleccionar etapa / scroll en detalle',
            'IZQUIERDA/DERECHA h/l  etapa anterior/siguiente',
            '1..9, 0  saltar a A1..A10',
            'TAB  cambiar foco  | d  detalle expandido',
            'F2/c  compacto  | F3/  buscar  | F4/f  filtro',
            'F5/s  resumen  | g/G  primera/ultima',
            'F1/?  ayuda  | r  repintar sin ejecutar',
            'F6/v  alternar ALGORITMOS / SERVICIOS (captura R119)',
            'En SERVICIOS: ARRIBA/ABAJO cambia SSH, FTP, SMB',
            'En SERVICIOS: IZQ/DER selecciona familia; 1/2/3 servicio',
            'En SERVICIOS: a regresa a A1-A10',
            'q  salir; ESC cierra ayuda',
            'Sin red, sin escritura, sin despacho, sin riesgo acreditado',
        ]
        interior = _panel('AYUDA', _wrapped(rows, width - 6), width, height - 4)
        return top + interior + [_fit('F1 cerrar  |  q cerrar ayuda  |  P8:NO-GO', width)]
    vis = visible_indices(report, state) if not service_mode else ()
    if service_mode:
        entries = entries_s
        details_rows = details_s
        summary_content = summary_s
        nav_title = 'SERVICIOS / FAMILIAS'
    else:
        entries = []
        for i in vis:
            stage = report['a10']['stages'][i]
            marker = '>' if i == state.selected else ' '
            status = _short(stage['status'], 20 if not state.compact else 13)
            entries.append(f"{marker} {stage['algorithm']}  {status}")
        if not entries:
            entries = ['(sin coincidencias)', 'F3 o / para buscar', 'F4 para alternar filtro']
        details_rows = detail_rows(report, state.selected)
        summary_content = summary_rows(report)
        nav_title = 'ALGORITMOS'
    if documentary is not None:
        if 'r119_live' not in report:
            raise DashboardError('documentary_requires_r119')
        protocol = SERVICE_ORDER[state.service_selected].upper() if service_mode else None
        study_lines = documentary_lines(documentary, protocol)
        # The original sealed host report is never mutated or merged with R422.
        # Put the separate source first where relevant; keep every original row.
        if service_mode or state.selected in (1, 5, 6, 7, 8, 9):
            details_rows = study_lines + ['--- CAPTURA FISICA R119 ---', ''] + details_rows
        summary_content = summary_content[:3] + study_lines[:8] + summary_content[3:]
    focus = '>' if state.focus == 'STAGES' else ' '
    panel_height = height - 5
    if width >= 114 and state.show_summary and not state.compact:
        nav_width = 33
        summary_width = 29
        detail_width = width - nav_width - summary_width - 4
        nav = _panel(f'{focus} {nav_title}', entries, nav_width, panel_height)
        det = _panel(f'{active_label} / DETALLE',
                     _wrapped(details_rows, detail_width - 4),
                     detail_width, panel_height, state.scroll)
        summary = _panel('ESTADO / AUDITORIA',
                         _wrapped(summary_content, summary_width - 4),
                         summary_width, panel_height)
        body = [a + '  ' + b + '  ' + c for a, b, c in zip(nav, det, summary)]
    elif width >= 78 and not state.compact:
        nav_width = 33
        detail_width = width - nav_width - 2
        nav = _panel(f'{focus} {nav_title}', entries, nav_width, panel_height)
        details = list(details_rows)
        if state.show_summary:
            details = [('ESTADO: P8 NO-GO / RF ND / VM CAPTURADAS' if 'r119_live' in report
                        else 'ESTADO: P8 NO-GO / RF ND / VM NO'), ''] + details
        det = _panel(f'{active_label} / DETALLE',
                     _wrapped(details, detail_width - 4),
                     detail_width, panel_height, state.scroll)
        body = [a + '  ' + b for a, b in zip(nav, det)]
    else:
        rows = ([f'SERVICIO {SERVICE_ORDER[state.service_selected].upper()}',
                 f'FAMILIA {label_s}', ''] if service_mode else
                [f'ETAPA {active["algorithm"]}  FILTRO {state.filter_mode}',
                 f'NAVEGABLES: {len(vis)}/10', ''])
        rows += (summary_content if state.focus == 'SUMMARY' else details_rows)
        body = _panel('DETALLE / COMPACTO', _wrapped(rows, width - 4),
                      width, panel_height, state.scroll)
    mode = ('MODO:SERVICIOS  SERVICIO:' + SERVICE_ORDER[state.service_selected].upper() +
            '  FOCO:' + state.focus if service_mode else
            ('BUSCAR: ' + state.query + '_' if state.search_active else
             f'FILTRO:{state.filter_mode}  FOCO:{state.focus}'))
    footer = ('  F6/v Algoritmos-Servicios | UP/DOWN servicio | LEFT/RIGHT familia | '
              '1/2/3 SSH/FTP/SMB | q salir' if service_mode else
              '  F6/v Servicios | UP/DOWN etapa | LEFT/RIGHT mover | '
              'F1 ayuda | F2 compacto | q salir')
    return (top + body + [_fit(mode + '  SOLO LECTURA', width),
                          _fit(footer, width)])[:height]


def _key_name(code: int, curses_module: Any) -> str:
    keys = {curses_module.KEY_UP: 'UP', curses_module.KEY_DOWN: 'DOWN',
            curses_module.KEY_LEFT: 'LEFT', curses_module.KEY_RIGHT: 'RIGHT',
            curses_module.KEY_ENTER: 'ENTER', 10: 'ENTER', 13: 'ENTER',
            9: 'TAB', 27: 'ESC', 127: 'BACKSPACE', 8: 'BACKSPACE',
            curses_module.KEY_BACKSPACE: 'BACKSPACE'}
    for n in range(1, 7):
        keys[getattr(curses_module, f'KEY_F{n}', curses_module.KEY_F0 + n)] = f'F{n}'
    return keys.get(code, chr(code) if 32 <= code <= 126 else '')



def _selected_nav_span(line: str, state: DashboardState, width: int) -> tuple[int, int] | None:
    """Resaltado SOLO dentro del panel izquierdo; nunca sobre detalle/auditoría."""
    nav_width = 33  # mismo ancho fijo empleado en render_dashboard_frame
    if (state.help_open or state.compact or width < 78 or
            not line.startswith('| > ') or len(line) < nav_width or
            line[nav_width - 1] != '|'):
        return None
    # El primer y último carácter son los bordes del panel.
    return (1, nav_width - 1)


def run_dashboard_tui(report: dict[str, Any], *, documentary: dict[str, Any] | None = None) -> None:
    """Dashboard reactivo a teclas, pero sin temporizadores ni efectos operativos."""
    validate_dashboard_report(report)
    if documentary is not None:
        if 'r119_live' not in report:
            raise DashboardError('documentary_requires_r119')
        documentary_lines(documentary)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise RuntimeError('Dashboard TUI requiere una terminal interactiva real')
    import curses

    def _loop(screen: Any) -> None:
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.keypad(True)
        colors = False
        if curses.has_colors():
            try:
                curses.start_color()
                curses.use_default_colors()
                curses.init_pair(1, curses.COLOR_CYAN, -1)
                curses.init_pair(2, curses.COLOR_YELLOW, -1)
                curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_BLUE)
                # Texto normal legible en temas oscuros; fondo del usuario intacto.
                curses.init_pair(4, curses.COLOR_WHITE, -1)
                colors = True
            except curses.error:
                colors = False
        state = DashboardState()
        while True:
            screen.erase()
            height, width = screen.getmaxyx()
            frame = render_dashboard_frame(report, state, max(24, width - 1), height,
                                           documentary=documentary)
            for y, line in enumerate(frame[:height]):
                attr = curses.color_pair(4) if colors else 0
                if colors:
                    if y == 0:
                        attr = curses.color_pair(1) | curses.A_BOLD
                    elif y == 1:
                        attr = curses.color_pair(2) | curses.A_BOLD
                try:
                    screen.addnstr(y, 0, line, max(0, width - 1), attr)
                    if colors:
                        span = _selected_nav_span(line, state, max(24, width - 1))
                        if span is not None:
                            start, stop = span
                            screen.addnstr(y, start, line[start:stop], stop - start,
                                           curses.color_pair(3) | curses.A_BOLD)
                except curses.error:
                    pass
            screen.refresh()
            code = screen.getch()
            key = _key_name(code, curses)
            if not state.search_active and not state.help_open and key in ('q', 'Q'):
                break
            state = handle_key(report, state, key)
    curses.wrapper(_loop)
