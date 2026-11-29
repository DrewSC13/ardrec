"""R425: full-size synthetic software acceptance; never study observations."""
from fractions import Fraction
from pathlib import Path
import tempfile
import unittest

from ardrec.experiments import documentary_batch as batch
from ardrec.experiments import documentary_successor as bridge
from ardrec.experiments import documentary_readiness as ready
from ardrec.experiments import documentary_reconciliation as recon
from ardrec.experiments import documentary_cycle as cycle
from ardrec.experiments import r406_admin_inventory as inv
from ardrec.experiments import r410_material_i2 as materializer
from ardrec.experiments import r415_documentary_session as durable
from ardrec.experiments import r417_prospective_successor as successor
from ardrec.experiments.initial_assessment import compute
import test_r410_material_i2 as fixture


class Acceptance(unittest.TestCase):
    def setUp(self):
        f = fixture.Tests(); f.setUp()
        self.inventory, self.matrix, self.materials = f.inventory, f.matrix, f.materials
        self.previous_reviews = f.reviews
        self.old_rows, self.old, self.old_supports = materializer.build(
            self.inventory, self.matrix, self.previous_reviews, compute, set(), self.materials)
        self.template = batch.template(self.inventory, self.previous_reviews)
        self.source = {}
        self.filled = []
        for row in self.template:
            raw = ('R425_SYNTHETIC_SOFTWARE_FIXTURE:' + row['slot_id'] + ':' + row['dimension']).encode('ascii')
            h = inv.sha(raw); self.source[h] = raw
            self.filled.append(dict(row, ordinal='3', support_sha256=h,
                reviewer_reference='fixture-only', justification='Synthetic software acceptance only'))

    def candidate(self, rows=None):
        incoming = batch.reviews_from_input(self.inventory, self.template,
            batch.encode(self.filled if rows is None else rows), self.source.__getitem__, set(self.old_supports))
        return bridge.reconstruct(self.inventory, self.matrix, self.previous_reviews + incoming,
            compute, set(), self.materials, self.old, self.old_rows)

    def test_full_batch_exact_arithmetic(self):
        self.assertEqual(len(self.template), 108)
        plan, rows, material, supports, bindings = self.candidate()
        self.assertEqual(len(plan['new_ratings']), 108)
        self.assertEqual(material['review_count'], 162)
        self.assertEqual(material['r0_candidates'], 54)
        self.assertEqual(len(rows), 54)
        self.assertTrue(set(self.source) <= set(supports))
        for row in material['records']:
            self.assertEqual(row['ratings'], {'exposure':1,'probability':3,'impact':3})
            self.assertEqual(row['r0_candidate'], str(Fraction(1,3)))
            self.assertEqual(row['r0_domain_lower'], row['r0_domain_upper'])
            self.assertFalse(row['baseline_closed'])
            self.assertIsNone(row['confirmed_rf'])
        self.assertEqual(successor.check(self.old,self.old['sha256'],material,material['sha256'],reconciliations=bindings), plan)
        self.assertEqual(self.candidate(), (plan,rows,material,supports,bindings))

    def test_partial_does_not_complete_population(self):
        rows = [dict(r) for r in self.template]
        rows[:2] = self.filled[:2]
        plan, _, material, _, _ = self.candidate(rows)
        self.assertEqual(len(plan['new_ratings']), 2)
        self.assertEqual(material['r0_candidates'], 1)
        self.assertEqual(material['review_count'], 56)
        self.assertEqual(material['baseline_closed'], 0)

    def test_full_successor_replay_and_export_without_authority(self):
        _, _, material, supports, bindings = self.candidate()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            old = root/'old'; new = root/'new'; export = root/'export'
            old.mkdir(mode=0o700); new.mkdir(mode=0o700)
            with durable.Session(old,self.old,self.old['sha256'],create=True,excluded=self.old_supports) as s:
                head = s.replay()['sha256']
            before = (old/'session.sqlite3').read_bytes()
            with durable.Session(old,self.old,self.old['sha256'],excluded=None,read_only=True) as s:
                receipt = successor.migrate(s,head,material,material['sha256'],new,
                    additional_exclusions=supports,reconciliations=bindings)
            self.assertEqual((old/'session.sqlite3').read_bytes(), before)
            new_bytes=(new/'session.sqlite3').read_bytes()
            a = ready.build(material,material['sha256'],supports.__getitem__)
            with durable.Session(new,material,material['sha256'],excluded=None,read_only=True) as s:
                state = s.status(receipt['new_session_sha256'])
                self.assertEqual(state['generation'],0)
                self.assertEqual(state['reviews'],[])
                self.assertTrue(set(supports)<=s.excluded)
                b = recon.reconcile(a,a['sha256'],material,state,state['sha256'],set(supports))
            out = cycle.compose(a,a['sha256'],b,b['sha256'])
            self.assertEqual(len(out['rows']),54)
            self.assertEqual(sum(out['missing_ordinals'].values()),0)
            self.assertTrue(all(r['r0_candidate']=='1/3' and r['rf_documentary_candidate'] is None for r in out['rows']))
            self.assertEqual(out['cycle_disposition'],'BLOCKED_DOCUMENTARY_ONLY')
            self.assertEqual(out['p8'],'NO-GO'); self.assertEqual(out['a9'],'NOT_PUBLISHED')
            self.assertIsNone(out['transition']); self.assertIsNone(out['executable_agenda'])
            self.assertFalse(out['operational_authority'])
            cycle.export(export,out)
            self.assertEqual(cycle.verify_export(export,out),inv.sha((export/'SHA256SUMS').read_bytes()))
            self.assertEqual((new/'session.sqlite3').read_bytes(),new_bytes)
            # Synthetic assertions only: no service, network, or technical observation.
            reviews=[]; synthetic={}
            for unit in material['records']:
                slot=unit['slot_id']; raw=('R425_SYNTHETIC_ASSERTION:'+slot).encode('ascii')
                h=inv.sha(raw); synthetic[h]=raw
                reviews.append(dict(slot_id=slot,configuration_sha256=unit['main_file_sha256'],
                    condition_id='FIXTURE',review_id='fixture-'+slot,reviewer='fixture-only',
                    justification='Synthetic software assertion, not evidence',
                    classification='POSITIVO_VALIDO',dimensions=[4,4,4,4],support_sha256=[h]))
            with durable.Session(new,material,material['sha256'],excluded=receipt['exclusions']) as s:
                updated=s.append(state['sha256'],reviews,synthetic)
                self.assertEqual(updated['generation'],1)
                self.assertEqual(updated['report']['point_count'],54)
                with self.assertRaises(ValueError): s.append(state['sha256'],reviews,synthetic)
                self.assertEqual(s.status(updated['sha256']),updated)
            with durable.Session(new,material,material['sha256'],excluded=None,read_only=True) as s:
                restored=s.status(updated['sha256'])
                self.assertEqual(restored,updated)
                b=recon.reconcile(a,a['sha256'],material,restored,restored['sha256'],set(supports))
                out=cycle.compose(a,a['sha256'],b,b['sha256'])
                self.assertTrue(all(r['rf_documentary_candidate']=='4/9' for r in out['rows']))
                self.assertEqual(out['a6'],'ND'); self.assertEqual(out['a9'],'NOT_PUBLISHED')
                self.assertEqual(out['p8'],'NO-GO'); self.assertIsNone(out['confirmed_rf'])
                self.assertFalse(out['operational_authority']); self.assertIsNone(out['transition'])
            self.assertEqual((old/'session.sqlite3').read_bytes(),before)

if __name__ == '__main__': unittest.main(verbosity=2)
