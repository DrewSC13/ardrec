"""R437 native SQLite snapshot and restore, synthetic fixtures only."""
from pathlib import Path
import tempfile
import os
import stat
import unittest
from ardrec.experiments import documentary_backup as backup
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r410_material_i2 as materializer
from ardrec.experiments.initial_assessment import compute
import test_r410_material_i2 as fixture


class BackupTests(unittest.TestCase):
    def setUp(self):
        f=fixture.Tests(); f.setUp()
        _, self.material, supports=materializer.build(f.inventory,f.matrix,f.reviews,compute,set(),f.materials)
        self.pin=self.material['sha256']; self.excluded=set(supports)
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve(); self.source=self.root/'source'; self.source.mkdir(mode=0o700)
        with durable.Session(self.source,self.material,self.pin,create=True,excluded=self.excluded) as s:
            self.state=s.replay(); self.excluded=s.excluded
        self.head=self.state['sha256']; self.dest=self.root/'backup'

    def create(self):
        with durable.Session(self.source,self.material,self.pin,excluded=self.excluded,read_only=True) as s:
            return backup.backup(s,self.head,self.dest)

    def test_roundtrip(self):
        original=(self.source/'session.sqlite3').read_bytes()
        receipt=self.create(); restored=self.root/'restored'
        result=backup.restore(self.dest,self.material,self.pin,self.head,receipt['sha256'],restored,excluded=self.excluded)
        self.assertEqual(result['generation'],0)
        self.assertEqual(backup.verify(restored,self.material,self.pin,self.head,result['sha256'],excluded=self.excluded),result)
        with durable.Session(restored,self.material,self.pin,excluded=self.excluded,read_only=True) as s:
            self.assertEqual(s.status(self.head),self.state)
        self.assertEqual((self.source/'session.sqlite3').read_bytes(),original)

    def test_private_receipts_under_permissive_umask(self):
        previous = os.umask(0o022)
        try:
            receipt = self.create()
            restored = self.root/'restored'
            result = backup.restore(self.dest, self.material, self.pin, self.head,
                                    receipt['sha256'], restored, excluded=self.excluded)
            for directory in (self.dest, restored):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                for name in ('session.sqlite3', 'receipt.json'):
                    self.assertEqual(stat.S_IMODE((directory/name).stat().st_mode), 0o600)
            self.assertEqual(backup.verify(restored, self.material, self.pin, self.head,
                                           result['sha256'], excluded=self.excluded), result)
            (restored/'receipt.json').chmod(0o644)
            with self.assertRaisesRegex(ValueError, 'SOURCE_FILE_NOT_PRIVATE'):
                backup.verify(restored, self.material, self.pin, self.head,
                              result['sha256'], excluded=self.excluded)
        finally:
            os.umask(previous)

    def test_stale_pin(self):
        with durable.Session(self.source,self.material,self.pin,excluded=self.excluded,read_only=True) as s:
            with self.assertRaises(ValueError): backup.backup(s,'0'*64,self.dest)
        self.assertFalse(self.dest.exists())

    def test_collision(self):
        r=self.create(); before=(self.dest/'receipt.json').read_bytes()
        with self.assertRaises(FileExistsError): self.create()
        self.assertEqual((self.dest/'receipt.json').read_bytes(),before)
        self.assertEqual(backup.verify(self.dest,self.material,self.pin,self.head,r['sha256'],excluded=self.excluded),r)

    def test_tamper_receipt(self):
        self.create(); p=self.dest/'receipt.json'; p.write_bytes(b'{}')
        with self.assertRaises((ValueError,KeyError)): backup.verify(self.dest,self.material,self.pin,self.head,'0'*64,excluded=self.excluded)

    def test_wrong_exclusions(self):
        r=self.create()
        with self.assertRaises(ValueError): backup.verify(self.dest,self.material,self.pin,self.head,r['sha256'],excluded=set(self.excluded)|{'f'*64})

    def test_writable_source_denied(self):
        with durable.Session(self.source,self.material,self.pin,excluded=self.excluded) as s:
            with self.assertRaises(ValueError): backup.backup(s,self.head,self.dest)
        self.assertFalse(self.dest.exists())

    def test_tamper_database(self):
        r=self.create(); p=self.dest/'session.sqlite3'
        with p.open('ab') as f: f.write(b'changed')
        with self.assertRaises((ValueError, OSError)): backup.verify(self.dest,self.material,self.pin,self.head,r['sha256'],excluded=self.excluded)

    def test_generation_one_and_stale_restore(self):
        unit=self.material['records'][0]
        raw=b'R437 SYNTHETIC SOFTWARE ASSERTION NOT STUDY EVIDENCE'
        h=inv.sha(raw)
        review=dict(slot_id=unit['slot_id'],configuration_sha256=unit['main_file_sha256'],
            condition_id='FIXTURE',review_id='r437-fixture',reviewer='fixture-only',
            justification='Synthetic software assertion, not evidence',
            classification='POSITIVO_VALIDO',dimensions=[4,4,4,4],support_sha256=[h])
        old=self.create()
        with durable.Session(self.source,self.material,self.pin,excluded=self.excluded) as s:
            state=s.append(self.head,[review],{h:raw})
        with durable.Session(self.source,self.material,self.pin,excluded=self.excluded,read_only=True) as s:
            newer=backup.backup(s,state['sha256'],self.root/'newer')
        self.assertEqual(newer['generation'],1)
        with self.assertRaises(ValueError):
            backup.restore(self.dest,self.material,self.pin,state['sha256'],old['sha256'],self.root/'stale',excluded=self.excluded)
        self.assertFalse((self.root/'stale').exists())
        restored=backup.restore(self.root/'newer',self.material,self.pin,state['sha256'],newer['sha256'],self.root/'restored',excluded=self.excluded)
        self.assertEqual(restored['generation'],1)
        with durable.Session(self.root/'restored',self.material,self.pin,excluded=self.excluded,read_only=True) as s:
            self.assertEqual(s.status(state['sha256']),state)
            self.assertEqual(s.support(h),raw)
