from copy import deepcopy
import unittest
from ardrec.analytics.exact_preview import digest
from ardrec.coordination import e3_evidence_chain as chain
from ardrec.evidence import native_evidence_lifecycle as engine
import test_e3_evidence_chain as fixtures


class EvidenceLifecycleTests(unittest.TestCase):
    def prepare(self, **kwargs):
        f = fixtures.EvidenceChainTests()
        self.addCleanup(f.doCleanups)
        path, args = f.prepare(**kwargs)
        report = chain.build(path, **args)
        native = args['family_kwargs']['support_kwargs']['provenance_kwargs']
        policy = {'schema': engine.POLICY, **{k: native['catalog'][k] for k in engine.CONTEXT},
                  'catalog_sha256': native['expected_catalog_sha256'], 'max_generation_age': 2}
        return path, {'policy': policy, 'expected_policy_sha256': digest(policy),
                      'expected_chain_sha256': report['sha256'], 'chain_kwargs': args}, report

    def test_match_documentary_only(self):
        path, args, source = self.prepare()
        r = engine.build(path, **args)
        row = next(x for x in r['conditions'] if x['revisions'])
        # Full required/acceptance coverage is necessary even when bytes match.
        rev = row['revisions'][0]
        self.assertEqual(rev['documentary_admission'], 'DOCUMENTARY_MATCH')
        self.assertEqual(row['active_documentary_revision'], rev['revision_sha256'])
        self.assertEqual(row['technical_classification'], 'ND')
        self.assertIsNone(row['active_technical_revision'])
        self.assertIsNone(r['confirmed_rf'])
        self.assertTrue(engine.verify(r, r['sha256'], path, **args))

    def test_mismatch_is_not_negative_technical_evidence(self):
        path,args,_ = self.prepare(observed=b'Different synthetic content')
        row = next(x for x in engine.build(path, **args)['conditions'] if x['revisions'])
        self.assertEqual(row['revisions'][0]['documentary_admission'], 'DOCUMENTARY_MISMATCH')
        self.assertIsNone(row['confirmed_contribution'])

    def test_missing_material(self):
        path,args,_ = self.prepare(missing_read=True)
        row = next(x for x in engine.build(path, **args)['conditions'] if x['revisions'])
        self.assertEqual(row['decision'], 'UNRESOLVED')
        self.assertIsNone(row['active_documentary_revision'])

    def test_contradictory_material(self):
        path,args,_ = self.prepare(contradictory=True)
        row = next(x for x in engine.build(path, **args)['conditions'] if x['revisions'])
        self.assertEqual(row['decision'], 'CONTRADICTORY')
        self.assertIsNone(row['active_documentary_revision'])

    def test_wrong_policy_pin(self):
        path,args,_ = self.prepare()
        args['expected_policy_sha256'] = 'f'*64
        with self.assertRaisesRegex(ValueError, 'POLICY_PIN'):
            engine.build(path, **args)

    def test_policy_bool_not_integer(self):
        path,args,_ = self.prepare()
        args['policy']['max_generation_age'] = True
        args['expected_policy_sha256'] = digest(args['policy'])
        with self.assertRaisesRegex(ValueError, 'POLICY_AGE'):
            engine.build(path, **args)

    def test_foreign_policy_rehashed(self):
        path,args,_ = self.prepare()
        args['policy']['configuration_sha256'] = 'f'*64
        args['expected_policy_sha256'] = digest(args['policy'])
        with self.assertRaisesRegex(ValueError, 'POLICY_CONTEXT'):
            engine.build(path, **args)

    def test_wrong_chain_pin(self):
        path,args,_ = self.prepare()
        args['expected_chain_sha256'] = 'f'*64
        with self.assertRaisesRegex(ValueError, 'CHAIN_PIN'):
            engine.build(path, **args)

    def test_rehashed_promotion_rejected(self):
        path,args,_ = self.prepare()
        r = engine.build(path, **args)
        r['a6'] = 'POSITIVO_VALIDO'
        r.pop('sha256'); r['sha256'] = digest(r)
        with self.assertRaisesRegex(ValueError, 'AL06_A6_REPLAY'):
            engine.verify(r, r['sha256'], path, **args)

    def test_catalog_scope_and_determinism(self):
        path,args,_ = self.prepare()
        r = engine.build(path, **args)
        native = args['chain_kwargs']['family_kwargs']['support_kwargs']['provenance_kwargs']
        self.assertEqual({(x['service_scenario_id'],x['condition_id']) for x in r['conditions']},
                         {(x['service_scenario_id'],x['condition_id']) for x in native['catalog']['bindings']})
        self.assertEqual(r, engine.build(path, **args))

    def test_generation_age_boundary(self):
        _,args,report = self.prepare()
        row = report['attempts'][0]
        b = {'condition_id': row['condition_id']}
        g = row['incorporation_generation']
        self.assertEqual(engine._revision(row,b,g+2,2)['documentary_age_status'],'WITHIN_POLICY')
        self.assertEqual(engine._revision(row,b,g+3,2)['documentary_age_status'],'EXPIRED')
        with self.assertRaisesRegex(ValueError,'GENERATION'):
            engine._revision(row,b,g-1,2)

    @staticmethod
    def rev(i, admission='DOCUMENTARY_MATCH', age='WITHIN_POLICY'):
        return {'attempt_id':str(i),'incorporation_generation':i,'family_id':'F','variant':'V',
                'documentary_admission':admission,'documentary_age_status':age,'revision_sha256':str(i)*64}

    def test_equivalent_profiles_select_first(self):
        rows = [self.rev(2),self.rev(1)]
        r = engine._select(rows)
        self.assertEqual(r['active_documentary_revision'],'1'*64)
        self.assertEqual(r['distinct_documentary_profiles'],1)

    def test_conflict_no_newest_wins(self):
        r = engine._select([self.rev(1),self.rev(2,'DOCUMENTARY_MISMATCH')])
        self.assertEqual(r['decision'],'CONFLICT')
        self.assertIsNone(r['active_documentary_revision'])

    def test_incomplete_blocks_selection(self):
        self.assertEqual(engine._select([self.rev(1),self.rev(2,'INCOMPLETE')])['decision'],'UNRESOLVED')

    def test_expired_cannot_select(self):
        r = engine._select([self.rev(1,age='EXPIRED')])
        self.assertEqual(r['decision'],'EXPIRED')
        self.assertIsNone(r['active_documentary_revision'])

    def test_empty_condition(self):
        self.assertEqual(engine._select([])['decision'],'NO_REVIEWABLE_RECEIPT')

    def test_native_semantic_store_source_replay(self):
        from test_al06_semantic_publication import AL06SemanticPublicationTests
        from ardrec.coordination import e3_native_semantic_contract as native
        f = AL06SemanticPublicationTests()
        f.setUp(); self.addCleanup(f.doCleanups)
        s = f.create(); head, snap = s.head_sha256, s.analytical_snapshot_sha256
        s.close(); f.archive.close()
        args = {'catalog': f.bundle['catalog'], 'expected_catalog_sha256': f.bundle['expected_catalog_sha256'],
                'expected_head': head, 'archive_path': f.root/'archive', 'expected_snapshot': snap, **f.mode()}
        result = native.build(f.path, **args)
        self.assertEqual(result['generation'], 0)
        self.assertEqual(result['snapshot_sha256'], snap)
        self.assertEqual(result['a6'], 'ND')

    def test_native_semantic_store_wrong_source_pin(self):
        from test_al06_semantic_publication import AL06SemanticPublicationTests
        from ardrec.evidence import native_evidence_provenance as native
        f = AL06SemanticPublicationTests()
        f.setUp(); self.addCleanup(f.doCleanups)
        s = f.create(); head, snap = s.head_sha256, s.analytical_snapshot_sha256
        s.close(); f.archive.close()
        with self.assertRaisesRegex(ValueError, 'semantic_source_pin_mismatch'):
            native.build(f.path, catalog=f.bundle['catalog'], expected_catalog_sha256=f.bundle['expected_catalog_sha256'],
                         expected_head=head, archive_path=f.root/'archive', expected_snapshot=snap,
                         **f.mode(pin='f'*64))

    def test_positive_documentary_selection_with_full_coverage(self):
        for family_id in sorted(chain.content.FAMILIES):
            with self.subTest(family=family_id):
                path,args,_ = self.prepare(family_id=family_id)
                result = engine.build(path, **args)
                row = next(x for x in result['conditions'] if x['revisions'])
                rev = row['revisions'][0]
                self.assertEqual(rev['documentary_admission'], 'DOCUMENTARY_MATCH')
                self.assertEqual(row['active_documentary_revision'], rev['revision_sha256'])
                self.assertIsNone(row['active_technical_revision'])
