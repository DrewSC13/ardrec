"""Read-only DEV successor projection in the original R36.2 interface.

The resource receipt is historical provenance, not a live containment check,
permission, reservation, protocol receipt or analytical-state migration.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import json
import re
from uuid import UUID
import xml.etree.ElementTree as ET

from ardrec.coordination import cp36_session as cp
from ardrec.coordination.cp36_genesis_readback import GenesisMonitor, readback, topology_roles
from ardrec.coordination.native_dev_query import private_dir, read_private, pin
from ardrec.coordination.native_dev_event_journal import sha

SCHEMA = 'ardrec-dev-successor-offline-projection-v1'
RESOURCE_SCHEMA = 'ardrec-0087-g-r03-offline-reconciliation-v1'
RESOURCE_STATUS = 'SUCCESSOR_OFFLINE_RESOURCES_RECONCILED'
ROLES = ('runner', *cp.AGENDA)


def need(ok, code):
    cp.need(ok, 'SUCCESSOR_' + code)


def checked_report(root, report_pin):
    """Consume one independent raw receipt pin, not a glob or latest file."""
    root = private_dir(Path(root))
    pin(report_pin)
    d, actual = cp.source_entry(root, 'report.json')
    need(actual == report_pin, 'REPORT_PIN')
    return d


def bind(root, report_pin, historical, native, gate):
    root = private_dir(Path(root))
    d = checked_report(root, report_pin)
    need(d['schema'] == RESOURCE_SCHEMA and d['status'] == RESOURCE_STATUS and
         type(d['run_rc']) is int and d['run_rc'] == 0 and
         d['storage_mode'] == '0700' and d['native_binding'] == 'PENDING' and
         d['isolation'] == 'NOT_ACCREDITED', 'REPORT_STATUS')
    expected = {k: v for k, v in cp.boundary().items() if k != 'remote_writes'}
    expected.update(dev_closure='NOT_ACCEPTED', successor_vm_isolation='NOT_ACCREDITED')
    need(all(type(d.get(k)) is type(v) and d[k] == v for k, v in expected.items()), 'REPORT_BOUNDARY')
    tag = d['generation_id']
    need(type(tag) is str and re.fullmatch(r'[a-f0-9]{12}', tag) and tag != cp.GENERATION, 'GENERATION_ID')
    for k in ('source_generation_sha256', 'previous_report_sha256', 'previous_manifest_sha256', 'r02_report_sha256'):
        pin(d[k])
    need(type(d['backing_files_rehashed']) is int and d['backing_files_rehashed'] > 0, 'BACKING_COUNT')
    need(native['authority'] == 'FALSO' and native['native_attempts'] == 0 and native['generation'] == 0 and
         native['head_bytes_unchanged'] is True and gate['dispatch_allowed'] is False and
         gate['operational_authority'] is False and gate['granted_observations'] == 0, 'NATIVE_BOUNDARY')
    # Cross-check the retained source rather than trusting the new report's XML locator.
    source = private_dir(Path(d['xml_artifact_root']))
    need(source.parent == root.parent and source != root, 'SOURCE_ROOT')
    predecessor, actual = cp.source_entry(source, 'report.json')
    need(actual == d['previous_report_sha256'] and
         sha(read_private(source/'SHA256SUMS', 2*1024*1024)) == d['previous_manifest_sha256'], 'SOURCE_PIN')
    need(predecessor['schema'] == 'ardrec-0087-g-successor-resources-v1' and
         predecessor['status'] == 'INCOMPLETE' and predecessor['error'] == 'RuntimeError: CONTROLS_OR_INVENTORY_DRIFT' and
         predecessor['generation_id'] == tag and predecessor['roles'] == d['roles'] and
         predecessor['storage_dir'] == d['storage_dir'] and predecessor['boot_assets_dir'] == d['boot_assets_dir'], 'SOURCE_BINDING')
    need(predecessor['source_generation_sha256'] == d['source_generation_sha256'], 'SOURCE_GENERATION')
    storage = Path(d['storage_dir']); boot = Path(d['boot_assets_dir'])
    need(storage.is_absolute() and boot.is_absolute() and '..' not in storage.parts and '..' not in boot.parts and
         storage.name == 'dev-successor-0087-g-'+tag and boot.name == 'dev-successor-boot-0087-g-'+tag and
         storage.parent == boot.parent, 'RESOURCE_LOCATORS')
    need(set(d['roles']) == set(ROLES) == set(historical), 'ROLE_INVENTORY')
    old_names = {r['name'] for r in historical.values()}; old_ids = {r['uuid'] for r in historical.values()}
    roles = {}; inventory = {}
    for role in ROLES:
        row = d['roles'][role]
        name = row['name']; uid = row['uuid']
        need(name == 'ardrec-dev-successor-'+tag+'-'+role and str(UUID(uid)) == uid and
             name not in old_names and uid not in old_ids, 'IDENTITY')
        need(row['xml_file'] == role+'-offline.xml' and row['path'] == str(storage/(role+'.qcow2')) and
             row['kernel'] == str(boot/(role+'-kernel')) and row['initrd'] == str(boot/(role+'-initrd')), 'ROLE_LOCATORS')
        need(type(row['nic_count']) is int and row['nic_count'] == 0 and row['defined'] is False and row['booted'] is False and
             row['qcow2_check'] == 'PASS' and row['virtual_content_equal_parent'] is True, 'ROLE_BOUNDARY')
        raw = read_private(source/row['xml_file'], 2*1024*1024)
        need(sha(raw) == pin(row['xml_sha256']) and b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(), 'XML_PIN')
        try:
            x = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise ValueError("SUCCESSOR_XML_FORMAT") from exc
        need(x.tag == 'domain' and x.findtext('name') == name and x.findtext('uuid') == uid and
             not x.findall('.//interface') and not x.findall('.//hostdev') and not x.findall('.//filesystem') and
             not any('}' in e.tag for e in x.iter()), 'XML_OFFLINE_IDENTITY')
        disks = x.findall('devices/disk')
        need(len(disks) == 1 and disks[0].find('source') is not None and
             disks[0].find('source').get('file') == row['path'] and x.findtext('os/kernel') == row['kernel'] and
             x.findtext('os/initrd') == row['initrd'], 'XML_STORAGE')
        roles[role] = {'name': name, 'uuid': uid}
        inventory[role] = {**roles[role], 'xml_sha256': row['xml_sha256'], 'overlay_sha256': pin(row['sha256']),
                           'retained_nic_count': 0, 'retained_storage_check': 'PASS'}
    need(len({r['uuid'] for r in roles.values()}) == 4, 'DUPLICATE_UUID')
    cases = gate['services']
    need([r['protocol'] for r in cases] == list(cp.AGENDA) and
         all(r['identity']['configuration_sha256'] == native['configuration_sha256'] for r in cases), 'CASE_IDENTITY')
    # The association is solely for presentation. Native case identities are unchanged.
    return roles, {'schema': SCHEMA, 'scope': 'RETAINED_OFFLINE_RESOURCES_PRESENTATION_ONLY',
                   'generation_id': tag, 'resource_report_sha256': report_pin,
                   'source_report_sha256': actual, 'native_head_sha256': native['native_head_sha256'],
                   'configuration_sha256': native['configuration_sha256'], 'resources': inventory,
                   'agenda': [{'protocol': r['protocol'], 'native_identity': deepcopy(r['identity']),
                               'successor_domain': roles[r['protocol']], 'runner_domain': roles['runner'],
                               'association_scope': 'PRESENTATION_ONLY_NOT_NATIVE_REBINDING'} for r in cases],
                   'storage_rehashed_now': False, 'physical_isolation_accredited': False,
                   'native_binding': 'PENDING', 'dev_closure': 'NOT_ACCEPTED', **cp.boundary()}


class SuccessorMonitor(GenesisMonitor):
    def __init__(self, root, view, gate, native, roles, projection, **kwargs):
        super().__init__(root, view, gate, native, roles, **kwargs)
        self.projection = deepcopy(projection)

    def report(self):
        return {**super().report(), 'successor_offline': deepcopy(self.projection)}

    def summary(self):
        return 'SUCESOR OFFLINE / SIN AUTORIDAD'

    def lines(self):
        return ['SUCESOR: ' + self.projection['generation_id'], 'Inventario actual de UUID sucesores; no prueba de aislamiento.'] + super().lines()

    def detail_lines(self, selected, protocol, tab):
        if tab in ('eventos', 'informe'):
            return super().detail_lines(selected, protocol, tab)
        resource = self.projection['resources'][protocol.lower()]
        return ['SUCESOR OFFLINE: '+resource['name'], 'UUID='+resource['uuid'],
                'Contrato retenido sin NIC; vínculo operacional PENDIENTE.'] + super().detail_lines(selected, protocol, tab)


def open_projection(root, genesis_pin, head_pin, resource_root, resource_pin):
    view, gate, native = readback(root, genesis_pin, head_pin)
    roles, projection = bind(resource_root, resource_pin, topology_roles(native, gate), native, gate)
    return view, gate, native, roles, projection
