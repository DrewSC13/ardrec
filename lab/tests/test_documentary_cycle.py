"""Software fixtures only; no experimental observations."""
import copy
import tempfile
import unittest
from pathlib import Path
from ardrec.experiments import documentary_cycle as cycle
from ardrec.experiments import r406_admin_inventory as inv
import test_documentary_reconciliation as fixture


class CycleTests(unittest.TestCase):
    def setUp(self):
        f=fixture.ReconciliationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.a=f.readiness; self.b=f.join()

    def compose(self,a=None,b=None):
        a=self.a if a is None else a; b=self.b if b is None else b
        return cycle.compose(a,a['sha256'],b,b['sha256'])

    def changed(self,doc,edit):
        x=copy.deepcopy(doc); x.pop('sha256'); edit(x); return inv.seal(x)

    def test_cycle(self):
        d=self.compose(); self.assertEqual(len(d['rows']),54); self.assertEqual(d,self.compose())
        self.assertEqual(d['cycle_disposition'],'BLOCKED_DOCUMENTARY_ONLY'); self.assertIsNone(d['transition'])
        self.assertEqual(d['missing_ordinals'],{'exposure':0,'probability':54,'impact':54})

    def test_source_pin(self):
        with self.assertRaises(ValueError): self.compose(b=self.changed(self.b,lambda d:d.update(readiness_sha256='0'*64)))

    def test_authority(self):
        with self.assertRaises(ValueError): self.compose(b=self.changed(self.b,lambda d:d.update(p8='GO')))

    def test_units(self):
        with self.assertRaises(ValueError): self.compose(b=self.changed(self.b,lambda d:d['rows'].pop()))

    def test_missing(self):
        with self.assertRaises(ValueError): self.compose(b=self.changed(self.b,lambda d:d['rows'][0].update(missing_ordinals=[])))

    def test_no_operational_phase(self):
        with self.assertRaises(ValueError): self.compose(b=self.changed(self.b,lambda d:d['rows'][0].update(operational_phase='ACTIVO')))

    def test_no_transition(self):
        with self.assertRaises(ValueError): self.compose(b=self.changed(self.b,lambda d:d['closure'].update(candidate_transition='CERRADO')))

    def test_filters(self):
        d=self.compose(); self.assertIn('UNITS_DISPLAYED=18/54',cycle.render(d,'SSH'))
        self.assertIn('UNITS_DISPLAYED=1/54',cycle.render(d,slot='FTP-01'))
        with self.assertRaises(ValueError): cycle.render(d,'SSH','FTP-01')

    def test_export(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path).resolve()/'export'; d=self.compose(); pin=cycle.export(root,d)
            self.assertEqual(cycle.verify_export(root,d),pin)
            with self.assertRaises(FileExistsError): cycle.export(root,d)
            self.assertEqual(len((root/'units.csv').read_text().splitlines()),55)

    def test_export_tamper(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path).resolve()/'export'; d=self.compose(); cycle.export(root,d)
            (root/'units.csv').write_bytes(b'changed')
            with self.assertRaises(ValueError): cycle.verify_export(root,d)

    def test_export_extra_file(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path).resolve()/'export'; d=self.compose(); cycle.export(root,d)
            (root/'extra').write_bytes(b'x')
            with self.assertRaises(ValueError): cycle.verify_export(root,d)

    def test_export_partial(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path).resolve()/'export'; d=self.compose(); cycle.export(root,d)
            (root/'SHA256SUMS').unlink()
            with self.assertRaises(ValueError): cycle.verify_export(root,d)

if __name__=='__main__': unittest.main()
