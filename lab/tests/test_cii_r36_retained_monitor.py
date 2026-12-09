"""MODELO only. No live lab, no dispatch or credentials."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from threading import Event
from ardrec.coordination.r36_retained_monitor import Cursor, tail, reopen_report, sha, Monitor, main
from ardrec.coordination import native_dev_event_journal as journal
from ardrec.coordination import r36_product_cli as cli
from ardrec.coordination import d05c_prepared_view as prepared
from test_cii_d05c_prepared_view import fixture

class ModelTests(unittest.TestCase):
    def setUp(self):
        from ardrec.coordination import native_dev_event_journal as j, native_dev_query as n
        self.j, self.n = j, n
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name).resolve() / 'journal'
        j.create(self.path)
        self.bundle = 'a' * 64

    def report(self, **changes):
        doc = dict(schema=self.n.SCHEMA+'-analysis-history-decision-cycle', scope='RETAINED_DEV_SNAPSHOT_ONLY',
                   input_sha256=self.bundle, services=[{}], generation=1,
                   head_sha256='b'*64, snapshot_sha256='c'*64, configuration_sha256='d'*64,
                   operational_dispatch=False, original_content_unchanged=True,
                   live_freshness_accredited=False, physical_observations=0,
                   a6='ND', confirmed_rf=None, p8='NO-GO')
        for name in ('analytical_cycle','analytical_history','decision_review'):
            part={'scope':'MODEL_TEST_FIXTURE_ONLY'}; part['sha256']=self.n.digest(part); doc[name]=part
        doc.update(changes); doc['sha256'] = self.n.digest(doc)
        raw = self.n.canonical(doc)
        p = self.path / ('native-query-'+doc['sha256']+'.json')
        p.write_bytes(raw); p.chmod(0o600)
        self.j.append(self.path,'A10_QUERY_STARTED',{'bundle_sha256':self.bundle})
        self.j.append(self.path,'A10_QUERY_FINISHED',{'bundle_sha256':self.bundle,
            'report_sha256':doc['sha256'],'report_raw_sha256':sha(raw),'services':1})
        return doc,p

    def open(self,doc):
        return reopen_report(self.path,bundle_sha256=self.bundle,report_sha256=doc['sha256'])

    def test_reopen_byte_exact_without_query(self):
        from unittest.mock import patch
        doc,p=self.report(); before={f.name:sha(f.read_bytes()) for f in self.path.iterdir()}
        with patch.object(self.n,'query',side_effect=AssertionError('query must not run')):
            self.assertEqual(self.open(doc),doc)
        self.assertEqual(before,{f.name:sha(f.read_bytes()) for f in self.path.iterdir()})

    def test_cursor_suffix_and_no_duplicates(self):
        rows,c=tail(self.path); self.assertEqual(rows,())
        self.report(); rows,c=tail(self.path,c); self.assertEqual(len(rows),2)
        self.assertEqual(tail(self.path,c),((),c))

    def test_cursor_truncation(self):
        self.report(); _,c=tail(self.path)
        with self.assertRaisesRegex(ValueError,'JOURNAL_TRUNCATED'):
            tail(self.path,Cursor(c.sequence+1,c.event_sha256))

    def test_cursor_prefix_replacement(self):
        self.report()
        with self.assertRaisesRegex(ValueError,'JOURNAL_PREFIX_CHANGED'):
            tail(self.path,Cursor(1,'f'*64))

    def test_raw_tamper(self):
        doc,p=self.report(); p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError,'REOPEN_RAW_PIN'): self.open(doc)

    def test_missing_finish(self):
        self.j.append(self.path,'A10_QUERY_STARTED',{'bundle_sha256':self.bundle})
        with self.assertRaisesRegex(ValueError,'REOPEN_FINISH_NOT_UNIQUE'):
            reopen_report(self.path,bundle_sha256=self.bundle,report_sha256='b'*64)

    def test_reject_operational_claim(self):
        doc,p=self.report(physical_observations=1)
        with self.assertRaisesRegex(ValueError,'REOPEN_SCOPE'): self.open(doc)

    def test_reject_symlink(self):
        doc,p=self.report(); target=p.with_suffix('.bak'); p.rename(target); p.symlink_to(target)
        with self.assertRaises(OSError): self.open(doc)

    def test_reject_wrong_bundle(self):
        doc,p=self.report()
        with self.assertRaisesRegex(ValueError,'REOPEN_FINISH_NOT_UNIQUE'):
            reopen_report(self.path,bundle_sha256='e'*64,report_sha256=doc['sha256'])

    def test_reject_confirmed_rf_claim(self):
        doc,p=self.report(confirmed_rf='0')
        with self.assertRaisesRegex(ValueError,'REOPEN_SCOPE'): self.open(doc)

    def test_reject_component_seal(self):
        doc,p=self.report(analytical_cycle={'sha256':'f'*64})
        with self.assertRaisesRegex(ValueError,'REOPEN_COMPONENT_SEAL'): self.open(doc)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name).resolve()/'journal'; journal.create(self.path)
        self.sample=lambda: {'inventory_status':'OBSERVED','historical_domains':dict.fromkeys(('ssh','ftp','smb','runner'),'shut off')}
    def monitor(self,**kw): return Monitor(self.path,sampler=self.sample,**kw)
    def test_pending_and_no_authority(self):
        m=self.monitor(); s=m.snapshot(); self.assertEqual(s['host_status'],'PENDING'); self.assertFalse(s['dispatch_allowed'])
        m.poll(); self.assertEqual(m.role_status('ssh'),'SHUT OFF'); self.assertEqual(m.snapshot()['physical_observations'],0)
    def test_incremental_native_events(self):
        m=self.monitor(); m.poll()
        journal.append(self.path,'A10_QUERY_STARTED',{'bundle_sha256':'a'*64})
        m.poll(); self.assertEqual(len(m.snapshot()['events']),1)
        m.poll(); self.assertEqual(len(m.snapshot()['events']),1)
    def test_truncated_history_hides_unverified_events(self):
        m=self.monitor(); initial=(self.path/'events.json').read_bytes()
        journal.append(self.path,'A10_QUERY_STARTED',{'bundle_sha256':'a'*64}); m.poll()
        (self.path/'events.json').write_bytes(initial); m.poll()
        self.assertEqual(m.snapshot()['events'],[]); self.assertIsNone(m.snapshot()['journal_head'])
        self.assertTrue(m.snapshot()['journal_status'].startswith('ERROR:'))
    def test_stale_is_not_current(self):
        t=[0]; m=self.monitor(clock=lambda:t[0]); m.poll(); t[0]=10
        self.assertEqual(m.snapshot()['host_status'],'STALE'); self.assertEqual(m.role_status('ssh'),'ND')
    def test_worker_does_not_block_snapshot(self):
        started=Event(); release=Event()
        def slow(): started.set(); release.wait(2); return self.sample()
        m=Monitor(self.path,sampler=slow); m.start()
        try:
            self.assertTrue(started.wait(1)); self.assertEqual(m.snapshot()['host_status'],'PENDING')
        finally: release.set(); self.assertTrue(m.close())
    def test_report_pin_pair_required(self):
        with self.assertRaisesRegex(ValueError,'REOPEN_PAIR_REQUIRED'): self.monitor(bundle_sha256='a'*64)
    def test_report_failure_does_not_promote(self):
        m=self.monitor(bundle_sha256='a'*64,report_sha256='b'*64); m.poll(); s=m.snapshot()
        self.assertEqual(s['report_status'],'NOT_FOUND_IN_VERIFIED_PREFIX'); self.assertIsNone(s['confirmed_rf']); self.assertIsNone(s['report'])
    def test_native_report_reopened_and_projected(self):
        doc={'sha256':'b'*64,'input_sha256':'a'*64,'configuration_sha256':'c'*64,'generation':1,'head_sha256':'d'*64,'snapshot_sha256':'e'*64,'scope':'RETAINED_DEV_SNAPSHOT_ONLY','services':[{'service_scenario_id':'MODEL','confirmed_phase':'PREPARADO','candidate_phase':'PREPARADO','declared_r0':'0','declared_criticality':'0'}]}
        from ardrec.coordination import native_dev_query as native
        m=self.monitor(bundle_sha256='a'*64,report_sha256='b'*64)
        journal.append(self.path,'A10_QUERY_STARTED',{'bundle_sha256':'a'*64})
        journal.append(self.path,'A10_QUERY_FINISHED',{'bundle_sha256':'a'*64,'report_sha256':'b'*64,'report_raw_sha256':'f'*64,'services':1})
        with patch('ardrec.coordination.r36_retained_monitor.reopen_report',return_value=doc) as op, patch.object(native,'_tui_cycle',return_value=(doc,{})), patch.object(native,'query',side_effect=AssertionError):
            m.poll()
        op.assert_called_once(); self.assertEqual(m.snapshot()['report_status'],'VERIFIED_RETAINED_ONLY'); self.assertEqual(m.snapshot()['report']['sha256'],'b'*64)
    def test_cli_routes_original_tui(self):
        docs,pins=fixture(); view=prepared.replay(docs,**pins)
        args=['--d05-seguimiento','--root','/model-only','--view-sha256',view['sha256'],'--tui']
        for name,pin in pins.items(): args+=['--'+name.replace('_','-'),pin]
        with patch.object(prepared,'load',return_value=view), patch('ardrec.coordination.r36_readonly_dashboard.run_tui') as tui:
            self.assertEqual(cli.main(args),0)
        self.assertEqual(tui.call_args.kwargs['prepared_report'],view); self.assertIsInstance(tui.call_args.kwargs['retained_monitor'],Monitor)
    def test_snapshot_is_copy(self):
        m=self.monitor(); m.poll(); m.snapshot()['host']['historical_domains']['ssh']='running'
        self.assertEqual(m.role_status('ssh'),'SHUT OFF')
    def test_original_tui_events_report_and_exit(self):
        import sys, types
        from ardrec.coordination import r36_readonly_dashboard as d
        docs,pins=fixture(); view=prepared.replay(docs,**pins)
        m=self.monitor(); m.poll(); output=[]; keys=iter(map(ord,'otq'))
        class Terminal:
            def keypad(self,*a): pass
            def timeout(self,*a): pass
            def getmaxyx(self): return 40,120
            def erase(self): pass
            def addnstr(self,y,x,s,*a): output.append(s)
            def refresh(self): pass
            def getch(self): return next(keys)
        fake=types.ModuleType('curses'); fake.error=type('CursesError',(Exception,),{})
        for i,name in enumerate(('KEY_F11','KEY_HOME','KEY_END','KEY_NPAGE','KEY_PPAGE','KEY_RIGHT','KEY_LEFT','KEY_UP','KEY_DOWN','KEY_ENTER','KEY_BACKSPACE'),300): setattr(fake,name,i)
        fake.A_BOLD=1; fake.noecho=lambda:None; fake.curs_set=lambda *a:None; fake.has_colors=lambda:False
        fake.wrapper=lambda fn: fn(Terminal())
        with patch.object(m,'start') as start, patch.object(sys,'stdin',types.SimpleNamespace(isatty=lambda:True)), patch.object(sys,'stdout',types.SimpleNamespace(isatty=lambda:True)), patch.dict(sys.modules,{'curses':fake}), patch('subprocess.run',side_effect=AssertionError('unexpected host call')):
            d.run_tui({},prepared_report=view,retained_monitor=m)
        start.assert_called_once(); self.assertTrue(any('SEGUIMIENTO LOCAL' in s for s in output)); self.assertTrue(any('REAPERTURA A10 RETENIDA' in s for s in output))


class FooterTests(unittest.TestCase):
    """MODELO: no host mutations; every original control stays visible."""
    def test_all_original_shortcuts_wrap_without_clipping(self):
        from ardrec.coordination import r36_readonly_dashboard as d
        for width in (76, 80, 100, 120, 160, 240):
            with self.subTest(width=width):
                rows = d.r36_control_rows(width)
                self.assertTrue(rows)
                self.assertTrue(all(len(row) <= width-2 for row in rows))
                self.assertEqual('  '.join(rows).split('  '), list(d.R36_CONTROL_LABELS))
                for key in 'saejbmudikotv/?q':
                    # v has its F11 alias in the label.
                    self.assertTrue(any(label.startswith('['+key+']') or label.startswith('['+key+'/') for label in d.R36_CONTROL_LABELS), key)

    def test_follow_footer_persists_in_every_tab_and_search(self):
        import sys, types
        from ardrec.coordination import r36_readonly_dashboard as d
        docs,pins=fixture(); view=prepared.replay(docs,**pins)
        for width,height in ((76,20),(100,25),(120,40),(160,45)):
            with self.subTest(width=width,height=height):
                keys = iter([*map(ord,'aebmjudikotsv?'),ord('/'),ord('X'),27,ord('0'),ord('q')])
                frames=[]
                class Terminal:
                    def keypad(self,*a): pass
                    def timeout(self,*a): pass
                    def getmaxyx(self): return height,width
                    def erase(self): frames.append([])
                    def addnstr(self,y,x,s,n,*a):
                        if n >= 0: frames[-1].append((y,x,s[:n]))
                    def refresh(self): pass
                    def getch(self): return next(keys)
                fake=types.ModuleType('curses'); fake.error=type('CursesError',(Exception,),{})
                for i,name in enumerate(('KEY_F11','KEY_HOME','KEY_END','KEY_NPAGE','KEY_PPAGE','KEY_RIGHT','KEY_LEFT','KEY_UP','KEY_DOWN','KEY_ENTER','KEY_BACKSPACE'),300): setattr(fake,name,i)
                fake.A_BOLD=1; fake.noecho=lambda:None; fake.curs_set=lambda *a:None; fake.has_colors=lambda:False
                fake.wrapper=lambda fn: fn(Terminal())
                m=Monitor(sampler=lambda: {'inventory_status':'OBSERVED','historical_domains':{p:'shut off' for p in ('ssh','ftp','smb','runner')}})
                m.poll()
                with patch.object(m,'start'), patch.object(sys,'stdin',types.SimpleNamespace(isatty=lambda:True)), patch.object(sys,'stdout',types.SimpleNamespace(isatty=lambda:True)), patch.dict(sys.modules,{'curses':fake}), patch('subprocess.run',side_effect=AssertionError('unexpected host call')):
                    d.run_tui({},prepared_report=view,retained_monitor=m)
                rows=d.r36_control_rows(width); top=height-len(rows)
                for frame in frames:
                    self.assertEqual([s for y,x,s in frame if y>=top],list(rows))
                    self.assertTrue(all(0<=y<height and x+len(s)<width for y,x,s in frame))
                for tab in ('MATEMATICA','SEMANTICA','JSON','MODELO','A1A2','HISTORIAL','ARCHIVO','EVENTOS','INFORME','SOPORTES','AYUDA'):
                    self.assertTrue(any(tab in s for frame in frames for y,x,s in frame if y<top),tab)
                self.assertTrue(any('Buscar:' in s for frame in frames for y,x,s in frame if y<top))

    def test_help_uses_the_same_control_inventory(self):
        from ardrec.coordination import r36_readonly_dashboard as d
        for retained in (False, True):
            lines=d.r36_product_help(retained)
            self.assertTrue(set(d.R36_CONTROL_LABELS).issubset(lines))
        self.assertEqual(d.R36_TABS,{ord(k):v for k,v in zip('aejm dikbtou'.replace(' ',''),('algoritmo','soportes','json','semantica','a1a2','historial','archivo','matematica','informe','eventos','modelo'),strict=True)})
