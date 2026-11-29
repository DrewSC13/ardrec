"""R445 history CLI, synthetic native R415 fixtures only."""
import contextlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from ardrec.experiments import documentary_history_cli as cli
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r415_documentary_session as durable
from test_r414_reviewed_risk import material, review, RAW, PIN


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.source = self.root/'session'; self.source.mkdir(mode=0o700)
        self.matdir = self.root/'material'; self.matdir.mkdir(mode=0o700)
        self.mat = self.matdir/'material-report.json'; self.doc = material(True)
        cli._write(self.mat, inv.canonical(self.doc))
        with durable.Session(self.source, self.doc, self.doc['sha256'], create=True) as s:
            self.head = s.replay()['sha256']
            self.exclusions = inv.sha(inv.canonical(sorted(s.excluded)))
        self.dest = self.root/'export'

    def export(self, **kw):
        args = dict(session=self.source, material_path=self.mat, material_pin=self.doc['sha256'],
                    expected_head=self.head, exclusion_pin=self.exclusions, destination=self.dest)
        args.update(kw)
        return cli.export(**args)

    def test_genesis(self):
        before = (self.source/'session.sqlite3').read_bytes()
        r = self.export()
        self.assertEqual((r['generation_count'], r['row_count']), (1,54))
        self.assertEqual(cli.verify_export(self.dest, r['sha256']), r)
        self.assertEqual((self.source/'session.sqlite3').read_bytes(), before)

    def test_multiple_generations(self):
        with durable.Session(self.source, self.doc, self.doc['sha256']) as s:
            self.head=s.append(self.head,[review(self.doc)],{PIN:RAW})['sha256']
        r=self.export(); self.assertEqual(r['row_count'],108)
        self.assertIn(b'4/9', (self.dest/'trayectorias.csv').read_bytes())
        self.assertEqual(r, self.export(destination=self.root/'another'))

    def test_no_overwrite(self):
        r=self.export()
        with self.assertRaises(FileExistsError): self.export()
        self.assertEqual(cli.verify_export(self.dest,r['sha256']),r)

    def test_wrong_pins(self):
        for arg in ('material_pin','expected_head','exclusion_pin'):
            with self.subTest(arg=arg):
                with self.assertRaises(ValueError): self.export(**{arg:'0'*64})
                self.assertFalse(self.dest.exists())

    def test_tamper(self):
        r=self.export(); p=self.dest/'trayectorias.csv'
        with p.open('ab') as out: out.write(b'changed')
        with self.assertRaises(ValueError): cli.verify_export(self.dest,r['sha256'])

    def test_privacy(self):
        old=os.umask(0o022)
        try:
            r=self.export()
            self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode),0o700)
            for name in cli.FILES:
                self.assertEqual(stat.S_IMODE((self.dest/name).stat().st_mode),0o600)
            (self.dest/'receipt.json').chmod(0o644)
            with self.assertRaises(ValueError): cli.verify_export(self.dest,r['sha256'])
        finally: os.umask(old)

    def test_source_destination_denied(self):
        for parent in (self.source,self.matdir):
            with self.assertRaises(ValueError): self.export(destination=parent/'forbidden')
            self.assertFalse((parent/'forbidden').exists())

    def test_cli(self):
        buf=io.StringIO()
        args=['export','--session',str(self.source),'--material-report',str(self.mat),
              '--material-sha256',self.doc['sha256'],'--session-sha256',self.head,
              '--exclusions-sha256',self.exclusions,'--destination',str(self.dest)]
        with contextlib.redirect_stdout(buf): self.assertEqual(cli.main(args),0)
        pin=next(l.split('=',1)[1] for l in buf.getvalue().splitlines() if l.startswith('RECEIPT_SHA256='))
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(['verify','--directory',str(self.dest),'--receipt-sha256',pin]),0)
        self.assertIn('ROW_COUNT=54',buf.getvalue())
