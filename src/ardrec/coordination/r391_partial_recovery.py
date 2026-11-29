"""Read-only recovery of the interrupted R391 campaign, never a dispatcher."""
from ardrec.coordination import r391_dev_capture as capture
from ardrec.coordination import r389_session_binding as session
from ardrec.experiments import r382_profile_replay as native
from ardrec.experiments.reference_supports import read_file
from ardrec.analytics.exact_preview import canonical
import re

SCHEMA = 'ARDREC-R391-PARTIAL-RECOVERY-v1'
KNOWN_CODES = frozenset(('R391_GUEST_SCOPE','R391_EFFECTIVE_HOSTNAME_DRIFT',
    'R391_EFFECTIVE_IDENTITY_DRIFT','R391_GUEST_SUPPORT_SIZE','R391_GUEST_CAPTURE_ORDER',
    'R391_GUEST_FIXTURE_DRIFT','R391_GUEST_CONFIG_DRIFT','R391_GUEST_BOOT_DRIFT',
    'GUEST_NETWORK_NOT_ISOLATED','HISTORICAL_SERVICE_ALREADY_ACTIVE',
    'TEMP_WORKSPACE_ALREADY_EXISTS','R381E_RECEIPT_COLLISION','GUEST_RUNNER_NOT_ROOT',
    'R381E_SCOPE_MUST_BE_SMB_ONLY','FileNotFoundError','PermissionError','NameError',
    'TypeError','OSError','ValueError','RuntimeError','AttributeError'))


def failure_summary(receipt):
    native.sealed(receipt, receipt.get('sha256'))
    capture.need(receipt.get('schema') == 'ARDREC-R381E-GUEST-RECEIPT-v1'
        and receipt.get('protocol') == 'smb' and receipt.get('status') == 'FAIL'
        and receipt.get('r391_capture') is None, 'R391_PARTIAL_FAILURE_SCOPE')
    tests = receipt.get('tests')
    capture.need(type(tests) is list and len(tests) == 6 and all(type(t) is dict
        and type(t.get('name')) is str and type(t.get('passed')) is bool for t in tests),
        'R391_PARTIAL_TESTS')
    capture.need(len({t['name'] for t in tests}) == 6
        and sum(t['passed'] for t in tests) == 5
        and {t['name'] for t in tests if not t['passed']} == {'SANITIZED_SUPPORT_LOG_ARCHIVE'},
        'R391_PARTIAL_FAILURE_CHECKS')
    failures = receipt.get('failures')
    capture.need(type(failures) is list and len(failures) <= 64
        and all(type(v) is str and len(v) <= 4096 for v in failures), 'R391_PARTIAL_FAILURE_LIST')
    codes = sorted({word for value in failures for word in re.findall(r'[A-Za-z_][A-Za-z0-9_]*', value)
                    if word in KNOWN_CODES})
    return {'status':'FAILED_CAPTURE_NO_RETRY', 'receipt_internal_seal':receipt['sha256'],
        'external_receipt_pin_at_acquisition':False, 'capture_binding_present':False,
        'supports_verified':0,'guest_checks_passed':5,'guest_checks_total':6,
        'failed_required_checks':['SANITIZED_SUPPORT_LOG_ARCHIVE'],
        'failure_count':len(failures),'reported_failure_codes':codes,
        'dev_fixture_condition':'ND','operational_guard':'FALSO','a6':'ND'}


def shutdown(folder, row, plan):
    reservation = capture.read_json(folder/'reservation.json')
    native.sealed(reservation,reservation['sha256'])
    capture.need(reservation['schema']==capture.SCHEMA+'-reservation'
        and reservation['state']=='START_INTENT' and reservation['native_a5'] is False
        and reservation['p8']=='NO-GO', 'R391_PARTIAL_RESERVATION')
    session.equal_binding(reservation,session.binding(row,plan))
    native.pin(reservation['overlay_sha256'])
    capture.need(capture.read_json(folder/'execution-status.json')==
        {'process_alive':False,'exit_code':0,'forced_stop':False}
        and capture.orderly(capture.read_json(folder/'qmp-events.json'))
        and capture.no_nic(capture.read_json(folder/'pci-inventory.json')),
        'R391_PARTIAL_SHUTDOWN')
    names=('reservation.json','execution-status.json','qmp-events.json','pci-inventory.json')
    return {'reservation_sha256':reservation['sha256'], 'shutdown_record':'PASS',
        'retained_host_record_sha256':{name:capture.sha(read_file(folder/name,capture.MAX_LOG)) for name in names}}


def recover(workspace, plan, stored, stored_pin, model, probe_pin, review_pins, error_pin, delivery_pin):
    """No writes or subprocesses; only replay exact retained captures."""
    workspace=native.private_directory(workspace)
    session.verify_plan(plan,plan['sha256'],stored,stored_pin)
    native.pin(probe_pin);native.pin(delivery_pin);native.pin(error_pin)
    capture.need(set(review_pins)=={'ssh','ftp'}, 'R391_PARTIAL_REVIEW_PINS')
    reservation=capture.read_json(workspace/'campaign-reservation.json')
    capture.need(reservation==capture.seal({'schema':capture.SCHEMA+'-campaign-reservation',
        'plan_sha256':plan['sha256'],'state':'RESERVED_NO_RETRY','p8':'NO-GO'}), 'R391_PARTIAL_CAMPAIGN')
    preserved=capture.read_json(workspace/'sources-preserved.json')
    capture.need(preserved==capture.seal({'schema':capture.SCHEMA+'-source-preservation',
        'plan_sha256':plan['sha256'],'images':9,'pins_unchanged':True}), 'R391_PARTIAL_PRESERVATION')
    capture.need(not (workspace/'report.json').exists() and not (workspace/'SHA256SUMS').exists(),
        'R391_PARTIAL_FULL_REPORT_EXISTS')
    results=[]
    for row in plan['sessions']:
        p=row['protocol']; folder=native.private_directory(workspace/p)
        host=shutdown(folder,row,plan)
        if p in ('ssh','ftp'):
            reviewed=capture.read_capture(folder,plan,stored,stored_pin,None,probe_pin,existing=True)
            native.sealed(reviewed,review_pins[p])
            capture.need(reviewed['checks']==11 and reviewed['supports_verified']==5
                and reviewed['rust_supports_verified']==5 and reviewed['a6']=='ND'
                and reviewed['confirmed_rf'] is None and reviewed['operational_guard']=='FALSO'
                and reviewed['dev_fixture_condition']=='VERDADERO' and reviewed['protocol']==p,
                'R391_PARTIAL_SUCCESS_SCOPE')
            results.append({'protocol':p,'unit_id':row['unit_id'],'status':'DEV_READ_ONLY_VERIFIED',
                **host,'review':reviewed})
        else:
            capture.need(p=='smb' and not any(native.private_directory(folder/'capture').iterdir()),
                'R391_PARTIAL_SMB_INVENTORY')
            guest=capture.read_json(folder/'guest-receipt.json',exact=False)
            failure=failure_summary(guest)
            logs=sorted(folder.glob('command-failure-*.log'))
            capture.need(len(logs)==1,'R391_PARTIAL_LOG_INVENTORY')
            log=read_file(logs[0],capture.MAX_LOG)
            capture.need(capture.sha(log)==error_pin and b'identity-before.json' in log,
                'R391_PARTIAL_ERROR_LOG_PIN')
            results.append({'protocol':p,'unit_id':row['unit_id'],**host,**failure,
                'guest_receipt_file_sha256':capture.sha(read_file(folder/'guest-receipt.json',capture.MAX_LOG)),
                'error_log_sha256':error_pin})
    capture.need([r['protocol'] for r in results]==['ssh','ftp','smb'] and
        len({r['review']['boot_id_sha256'] for r in results[:2]})==2,
        'R391_PARTIAL_SESSION_SET')
    return capture.seal({'schema':SCHEMA,'scope':'RETAINED_DEV_PARTIAL_ONLY',
        'status':'PARTIAL_CLOSED_NO_RETRY','plan_sha256':plan['sha256'],
        'prior_delivery_sha256':delivery_pin,'model_report_sha256':model['sha256'],
        'model_is_physical_evidence':False,'sessions':results,
        'dev_sessions_verified':2,'supports_verified':10,'rust_supports_replayed':10,
        'guest_shutdown_records_verified':3,'source_preservation_record_sha256':preserved['sha256'],
        'source_images_preserved_as_recorded':9,'source_images_rehashed_in_recovery':0,
        'new_guest_boots':0,'new_protocol_executions':0,'new_rust_executions':0,
        'native_a5_reservations':0,'operational_dispatch':False,'a6':'ND',
        'confirmed_rf':None,'a9':'NOT_PUBLISHED','formal_pilots_admitted':0,
        'experimental_admitted':0,'p7':'DRAFT_NOT_FROZEN','p8':'NO-GO'})
