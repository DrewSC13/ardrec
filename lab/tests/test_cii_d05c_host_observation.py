import subprocess
import unittest
from unittest.mock import patch
from ardrec.coordination import d05c_host_observation as obs
from test_cii_d05c_prepared_view import fixture
from ardrec.coordination.d05c_prepared_view import replay

HEADER = b' Id   Name   State\n--------------------\n'


class D05CHostObservationTests(unittest.TestCase):
    def test_parse_exact_names(self):
        out = obs.parse_inventory(HEADER + b' 1 ardrec-r33-dev-ssh running\n - ardrec-r33-dev-ftp shut off\n 2 other running\n')
        self.assertEqual(out, {'ssh':'running','ftp':'shut off','smb':'NOT_LISTED','runner':'NOT_LISTED'})

    def test_empty_distinct_from_unknown(self):
        self.assertEqual(set(obs.parse_inventory(HEADER).values()), {'NOT_LISTED'})

    def test_malformed_rejected(self):
        for raw in (b'', HEADER+b'1 vm fake\n', HEADER+b'1 vm running\n2 vm paused\n'):
            with self.assertRaises(ValueError):
                obs.parse_inventory(raw)

    def test_readonly_command(self):
        with patch.object(obs.os,'geteuid',return_value=1000), patch.object(obs.subprocess,'run',return_value=subprocess.CompletedProcess(obs.COMMAND,0,HEADER)) as run:
            out=obs.sample()
        self.assertEqual(run.call_args.args[0],('/usr/bin/virsh','--readonly','--connect','qemu:///system','list','--all'))
        self.assertEqual(out['inventory_status'],'OBSERVED')
        self.assertFalse(out['operational_authority'])
        self.assertEqual(out['isolation_verified'],'ND')

    def test_unavailable_is_unknown(self):
        with patch.object(obs.os,'geteuid',return_value=1000), patch.object(obs.subprocess,'run',side_effect=subprocess.TimeoutExpired(obs.COMMAND,2)):
            out=obs.sample()
        self.assertEqual(out['inventory_status'],'ND')
        self.assertEqual(set(out['historical_domains'].values()),{'ND'})

    def test_root_no_command(self):
        with patch.object(obs.os,'geteuid',return_value=0), patch.object(obs.subprocess,'run') as run:
            self.assertEqual(obs.sample()['inventory_status'],'ND')
            run.assert_not_called()

    def test_distinct_panels(self):
        docs,pins=fixture()
        view=replay(docs,**pins)
        self.assertNotEqual(obs.detail(view,0,'ssh','algoritmo'), obs.detail(view,1,'ssh','algoritmo'))
        self.assertNotEqual(obs.detail(view,3,'ssh','algoritmo'), obs.detail(view,4,'ssh','algoritmo'))
        self.assertIn('EVENTOS DE PROTOCOLO: ninguno en esta preparacion',obs.detail(view,1,'ssh','eventos'))
        self.assertEqual(len({tuple(obs.detail(view,i,'ssh','algoritmo')) for i in range(10)}),10)
        self.assertFalse(view['dispatch_allowed'])

    def test_poll_rate(self):
        now=[0]
        calls=[]
        obj=obs.Observer(lambda: calls.append(1) or {'historical_domains':dict.fromkeys(obs.ROLES,'ND')},lambda:now[0])
        obj.refresh(); now[0]=3; obj.refresh(); now[0]=5; obj.refresh()
        self.assertEqual(len(calls),2)
