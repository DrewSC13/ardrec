"""R387: bounded offline identity contract, no guest boots in unit tests."""
from copy import deepcopy
from pathlib import Path
import unittest
from unittest.mock import patch

from ardrec.analytics.exact_preview import canonical
from ardrec.coordination import r387_identity as engine

PIN='a'*64


def rows():
    result=[]
    for p in engine.PROTOS:
        for n in (1,2):
            uid=engine.unit(p,n)
            m=engine.sha(uid.encode())
            base={'id':uid,'protocol':p,'kind':'INDIVIDUALIZED','virtual_size':4096,
                  'identity':{'machine_id_sha256':m,'hostname_sha256':m,
                              'stored_configuration_sha256':PIN},'receipt_seal':None}
            result.append(base)
            if n==1:
                clone=deepcopy(base);clone.update(id=uid+'-FUNCTIONAL',kind='FUNCTIONAL_OVERLAY',receipt_seal=PIN)
                result.append(clone)
    return result


def chain():
    paths=[Path('/private/top.qcow2'),Path('/private/base.qcow2')]
    doc=[{'format':'qcow2','filename':str(paths[0]),'virtual-size':4096,
          'full-backing-filename':str(paths[1]),'backing-filename':'base.qcow2'},
         {'format':'qcow2','filename':str(paths[1]),'virtual-size':4096}]
    return paths,doc


class IdentityTests(unittest.TestCase):
    def test_identity(self):
        raw=('1'*32+'\n\nlab-dev\n'+PIN+'\n').encode()
        value=engine.parse_identity(raw,PIN)
        self.assertEqual(value['machine_id_sha256'],engine.sha(b'1'*32))
        self.assertEqual(value['hostname_sha256'],engine.sha(b'lab-dev'))

    def test_invalid_identity(self):
        for machine in ('0'*32,'xyz','A'*32):
            with self.subTest(machine=machine),self.assertRaises(ValueError):
                engine.parse_identity((machine+'\nlab\n'+PIN+'\n').encode(),PIN)

    def test_configuration_drift(self):
        with self.assertRaisesRegex(ValueError,'R387_CONFIG_DRIFT'):
            engine.parse_identity(('1'*32+'\nlab\n'+PIN+'\n').encode(),'b'*64)

    def test_chain(self):
        paths,doc=chain();self.assertEqual(engine.check_chain(canonical(doc),paths),4096)

    def test_foreign_backing(self):
        paths,doc=chain();doc[0]['full-backing-filename']='/foreign/base.qcow2'
        with self.assertRaisesRegex(ValueError,'R387_BACKING_PATH'):
            engine.check_chain(canonical(doc),paths)

    def test_external_data(self):
        paths,doc=chain();doc[0]['format-specific']={'data':{'data-file':'foreign.raw'}}
        with self.assertRaisesRegex(ValueError,'R387_EXTERNAL_DATA'):
            engine.check_chain(canonical(doc),paths)

    def test_virtual_size(self):
        paths,doc=chain();doc[1]['virtual-size']=8192
        with self.assertRaisesRegex(ValueError,'R387_CHAIN_SIZE'):
            engine.check_chain(canonical(doc),paths)

    def test_distinct_and_bound(self):
        self.assertEqual(engine.compare(rows()),'FALSO')

    def test_identity_collision(self):
        data=rows();data[2]['identity']['machine_id_sha256']=data[0]['identity']['machine_id_sha256']
        with self.assertRaisesRegex(ValueError,'R387_IDENTITY_COLLISION'):
            engine.compare(data)

    def test_overlay_drift(self):
        data=rows();data[1]['identity']['hostname_sha256']='b'*64
        with self.assertRaisesRegex(ValueError,'R387_OVERLAY_IDENTITY_DRIFT'):
            engine.compare(data)

    def test_missing_unit(self):
        with self.assertRaisesRegex(ValueError,'R387_ROW_SET'):
            engine.compare(rows()[:-1])

    def test_spec_pin_before_tools(self):
        with patch.object(engine.subprocess,'run') as call:
            with self.assertRaisesRegex(ValueError,'R387_SPEC_PIN'):
                engine.inputs(Path('/private'),{},'f'*64)
            call.assert_not_called()
