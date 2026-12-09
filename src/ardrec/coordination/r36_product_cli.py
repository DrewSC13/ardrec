"""R36.2: htop-like terminal monitor from REAL R36 read-only evidence + DEV A1-A10.

Does not execute commands, contact networks, start VM, enable rules or run pentests.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from ardrec.coordination.r36_readonly_dashboard import (  # noqa: E402
    DashboardError, load_sources, text_report, run_tui,
)


def product_summary(retained):
    """Minimal presentation of verified retained data; no authority or state writes."""
    integrated = retained['integrated']
    guards = {r['protocol']: r['decision']['combined_guard'] for r in integrated.get('a3', {}).get('services', [])}
    return {'schema':'ardrec-r36-product-readonly-1', 'scope':'RETAINED_AND_MODEL_NOT_OPERATIONAL',
            'services':[{'protocol':p,'r0':retained['rows'][p]['initial_risk'],
                         'cn':retained['rows'][p]['normalized_criticality'],
                         'a3':guards.get(p,'ND'), 'a4':'NO_OPERATIONAL_SELECTION_ACCREDITED',
                         'a5':'NO_NEW_RESERVATION_ACCREDITED'} for p in ('ssh','ftp','smb')],
            'models':[{'kind':m['kind'],'cycle_status':m['data']['cycle_status'],
                       'native_report_sha256':m['data']['native_report_sha256'],
                       'generation_model_only':m['data']['generation_model_only']} for m in integrated.get('models',[])],
            'source_errors':{k:True for k in ('a3_error','models_error') if k in integrated},
            'physical_execution_accredited':False,'technical_a6':'ND','confirmed_rf':None,
            'operational_a9':'NOT_PUBLISHED','p8':'NO-GO'}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == '--cp36-sesion':
        from ardrec.coordination.cp36_session import main as session_main
        return session_main(argv[1:])
    if argv and argv[0] == '--d05-seguimiento':
        from ardrec.coordination.r36_retained_monitor import main as follow_main
        return follow_main(argv[1:])
    if argv and argv[0] == '--d05-preparacion':
        from ardrec.coordination.d05c_prepared_view import main as prepared_main
        return prepared_main(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__, epilog="D05: --d05-seguimiento --help / --d05-preparacion --help (vista sin despacho / no dispatch)")
    parser.add_argument('--r35-receipts', required=True, type=Path)
    parser.add_argument('--r36-snapshot', required=True, type=Path)
    parser.add_argument('--r361-receipts', required=True, type=Path)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--tui', action='store_true', help='interfaz curses htop-like')
    modes.add_argument('--texto', action='store_true', help='salida textual reproducible')
    modes.add_argument('--json', action='store_true', help='modelo con procedencia')
    parser.add_argument('--dev-retained', action='store_true', help='R36.2 / DEV retenido fijado, sin despacho')
    args = parser.parse_args(argv)
    try:
        view = load_sources(r35_dir=args.r35_receipts,
                            r36_dir=args.r36_snapshot,
                            r361_dir=args.r361_receipts)
    except (DashboardError, OSError, ValueError, TypeError, KeyError) as exc:
        print('R362_RESULT=BLOCKED_READONLY', file=sys.stderr)
        print('R362_ERROR=' + (str(exc)[:220]), file=sys.stderr)
        return 2
    if not args.dev_retained:
        if args.texto:
            sys.stdout.write(text_report(view))
        elif args.json:
            sys.stdout.write(json.dumps({k: v for k,v in view.items() if k != '_report'}, sort_keys=True, indent=2, ensure_ascii=True)+'\n')
        else:
            try:
                run_tui(view)
            except (DashboardError, RuntimeError):
                print('R362_TUI=UNAVAILABLE', file=sys.stderr)
                return 2
        return 0
    from ardrec.coordination.r36_dev_retained import load_retained
    from ardrec.coordination.r36_dev_integrated import load as load_integrated
    try:
        retained = load_retained()
    except (DashboardError, OSError, ValueError, KeyError, TypeError) as exc:
        if args.tui:
            run_tui(view, retained_error=type(exc).__name__)
        print('R362_RETAINED=BLOCKED_READONLY:'+type(exc).__name__, file=sys.stderr)
        return 2
    integrated = load_integrated()
    retained['integrated'] = integrated
    partial = 'a3_error' in integrated or 'models_error' in integrated
    if args.tui:
        try:
            run_tui(view, retained=retained)
        except (DashboardError, RuntimeError):
            print('R362_TUI=UNAVAILABLE', file=sys.stderr)
            return 2
    else:
        report = product_summary(retained)
        if args.json:
            print(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True))
        else:
            print('ARDREC R36.2 / RETENIDO Y MODELO / NO LIVE FISICO')
            for service in report['services']:
                print('{protocol} | R0={r0} CN={cn} | A3={a3} | A4={a4} | A5={a5}'.format(**service))
            for model in report['models']:
                print('MODELO '+model['kind']+' | '+model['cycle_status'])
            print('A6=ND RF=ND A9=NOT_PUBLISHED P8=NO-GO')
            if partial: print('FUENTES=PARTIAL')
    if partial:
        print('R362_INTEGRATED_SOURCES=PARTIAL', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
