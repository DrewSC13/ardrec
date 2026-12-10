"""Validar trazabilidad vigente y separar cobertura de aceptación / Current traceability."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASE = '228bdedf09d06906ddfa184525e9a7c60f4e2dc6'
SOURCE = '6a6d2d7889a683e459da46559c03dcd62616141b39f0d2680542f0e744c46c72'
REGISTRY = 'docs/traceability/development-v2.json'
EVIDENCE = 'docs/traceability/evidence-v2.json'
NOTE = 'docs/traceability/development-v2.md'
TOOL_TEST = 'test_traceability_current'
R7_TEST_MODULE = 'test_p8_diagnostic'
R7_TEST_IDS = frozenset({
    'test_p8_diagnostic.P8DiagnosticTests.test_all_29_profiles',
    'test_p8_diagnostic.P8DiagnosticTests.test_byte_limits_and_types',
    'test_p8_diagnostic.P8DiagnosticTests.test_documented_contract_and_cross_language_codes',
    'test_p8_diagnostic.P8DiagnosticTests.test_duplicate_full_schema',
    'test_p8_diagnostic.P8DiagnosticTests.test_non_utf8_and_surrogate',
    'test_p8_diagnostic.P8DiagnosticTests.test_nonfinite_values_rejected',
    'test_p8_diagnostic.P8DiagnosticTests.test_shared_vectors_exact_codes',
    'test_p8_diagnostic.P8DiagnosticTests.test_source_no_operational_imports',
    'test_p8_diagnostic.P8DiagnosticTests.test_unchanged_input',
})
# Reviewed requirement/component associations; update through an explicit source review.
COMPONENT_REQUIREMENTS = {'NUMERIC': ['AC-02', 'AC-15'], 'PROTOCOL': ['AC-02', 'AC-04'], 'TRANSPORT': ['AC-03'], 'STATE': ['AC-01', 'AC-10', 'AC-11', 'AC-18', 'AC-19', 'AC-22', 'AC-24'], 'RECONCILIATION': ['AC-05', 'AC-10', 'AC-11', 'AC-21', 'AC-27'], 'PERSISTENCE': ['AC-20', 'AC-21', 'AC-27'], 'JOURNAL': ['AC-05', 'AC-10', 'AC-11', 'AC-21'], 'SOCKET_RECONCILIATION': ['AC-03', 'AC-05', 'AC-11', 'AC-21'], 'MAGNITUDES': ['AC-02', 'AC-15', 'AC-16', 'AC-20'], 'TEMPORAL': ['AC-04', 'AC-10', 'AC-11', 'AC-21'], 'PROJECTION': ['AC-02', 'AC-07', 'AC-15', 'AC-16', 'AC-17', 'AC-19'], 'REFERENCES': ['AC-04', 'AC-14', 'AC-19'], 'ARCHIVE': ['AC-14', 'AC-20', 'AC-21', 'AC-27'], 'ANCHOR': ['AC-07', 'AC-19', 'AC-20', 'AC-21', 'AC-27'], 'COUNTERS': ['AC-10', 'AC-19', 'AC-20', 'AC-21'], 'PEER': ['AC-01', 'AC-03'], 'REFERENCE_AUDIT': ['AC-06', 'AC-07', 'AC-09', 'AC-13', 'AC-14', 'AC-15', 'AC-16'], 'TRACEABILITY_AUDIT': ['AC-27']}


R8_TEST_MODULE = 'test_p8_state_bridge'
R8_TEST_IDS = frozenset({
    'test_p8_state_bridge.P8StateBridgeTests.test_graph_exact_t1_to_t10_with_t5_variants',
    'test_p8_state_bridge.P8StateBridgeTests.test_all_eight_origins_and_eleven_transitions',
    'test_p8_state_bridge.P8StateBridgeTests.test_true_guards_are_structural_not_authority',
    'test_p8_state_bridge.P8StateBridgeTests.test_unknown_and_false_guards_block',
    'test_p8_state_bridge.P8StateBridgeTests.test_unexpected_or_duplicate_guard_rejected',
    'test_p8_state_bridge.P8StateBridgeTests.test_identity_mismatch_cannot_authorize',
    'test_p8_state_bridge.P8StateBridgeTests.test_generation_and_configuration_stale',
    'test_p8_state_bridge.P8StateBridgeTests.test_no_service_scope_and_terminal_states',
    'test_p8_state_bridge.P8StateBridgeTests.test_malformed_and_duplicate_json_rejected',
    'test_p8_state_bridge.P8StateBridgeTests.test_all_shared_p8_vectors_still_denied',
    'test_p8_state_bridge.P8StateBridgeTests.test_all_29_profiles_still_blocked',
    'test_p8_state_bridge.P8StateBridgeTests.test_invalid_types_are_fail_closed',
    'test_p8_state_bridge.P8StateBridgeTests.test_result_immutable_and_input_state_not_changed',
    'test_p8_state_bridge.P8StateBridgeTests.test_cannot_publish_or_reserve_attempt',
    'test_p8_state_bridge.P8StateBridgeTests.test_contract_and_historical_baseline_unchanged',
})


# R236: explicit native analytical publication test inventory.
# Synthetic integration only; historical acceptance unchanged.
R236_TEST_MODULE = "test_r236_native_risk_publication"
R236_TEST_IDS = frozenset({
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_01_exact_initial_values',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_02_catalog_positive_model',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_03_negative_model_is_explicit',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_04_missing_support_is_not_negative',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_05_exact_contribution',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_06_accumulation_maximum',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_07_no_evidence_preserves_r0',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_08_native_publication_and_readback',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_09_unknown_evidence_not_published_as_zero',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_10_inconsistent_projection_rejected',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_11_invalid_dimensions_rejected',
    'test_r236_native_risk_publication.NativeRiskPublicationTests.test_12_no_operational_claim',
})


# R289: reviewed R287 source revision; preserve the historical R26 inventory.
# R287 is a local archive integrity change, not operational acceptance.
R287_ARCHIVE_PATH = "src/ardrec/persistence/analytical_archive.py"
R287_ARCHIVE_BASE_SHA256 = "0b0fd6050930541cd3d871d6e11f20b0a95b33ec2996a975aa0b6867e024b189"
R287_ARCHIVE_REVIEWED_SHA256 = "99e3e14ed6459f4c20d2754c2fd1eb8bfda86a9bc1081e6b155ee025fd54ce98"
# R334 extends readback; the original R26 and R287 pins remain historical.
R334_ARCHIVE_REVIEWED_SHA256 = "cc290728ec11d0cbf66a509f7d4c4e5da45787dcf3f9965da1fb377a63686c1c"
# AL-06-0085: the reviewed native model batch extends the archive.
R287_ARCHIVE_CURRENT_SHA256 = "5b8a61052b24d25ec18f0a85ed8c7df676a6fc9a23053a8224f6d8f0bdaec167"
R287_TEST_MODULE = "test_r287_archive_identity"
R287_TEST_PATH = "tests/unit/test_r287_archive_identity.py"
R287_TEST_SHA256 = "d804565098604bbe31717a06cfe81de0b37d2005dbed0943d9a80ae341268000"
R287_TEST_IDS = frozenset({
    "test_r287_archive_identity.ArchiveIdentityTests.test_unchanged",
    "test_r287_archive_identity.ArchiveIdentityTests.test_entry_replaced_by_identical_bytes",
    "test_r287_archive_identity.ArchiveIdentityTests.test_permission_changed_after_sync",
    "test_r287_archive_identity.ArchiveIdentityTests.test_snapshot_directory_replaced",
    "test_r287_archive_identity.ArchiveIdentityTests.test_directory_changed_during_read",
})


# R294: explicit historical journal readback extension.
R294_TEST_MODULE = 'test_r294_journal_readback'
R294_TEST_IDS = frozenset({
    'test_r294_journal_readback.HistoricalDispatchCompatibilityTests.test_claim_preserves_counter_and_receipt',
    'test_r294_journal_readback.HistoricalDispatchCompatibilityTests.test_claim_without_reservation_refused',
    'test_r294_journal_readback.HistoricalDispatchCompatibilityTests.test_duplicate_claim_refused',
    'test_r294_journal_readback.HistoricalDispatchCompatibilityTests.test_uncertain_after_claim_remains_uncertain',
    'test_r294_journal_readback.HistoricalDispatchCompatibilityTests.test_wrong_reservation_binding_refused',
    'test_r294_journal_readback.JournalReadbackTests.test_01_empty',
    'test_r294_journal_readback.JournalReadbackTests.test_02_planned_and_idempotent',
    'test_r294_journal_readback.JournalReadbackTests.test_03_revoked',
    'test_r294_journal_readback.JournalReadbackTests.test_04_wrong_pin',
    'test_r294_journal_readback.JournalReadbackTests.test_05_sidecar_rejected',
    'test_r294_journal_readback.JournalReadbackTests.test_06_inconsistent_counter_rejected',
    'test_r294_journal_readback.JournalReadbackTests.test_07_cli',
    'test_r294_journal_readback.JournalReadbackTests.test_08_uncertain_reconciliation',
})
R294_SOURCE_SHA256 = {'src/ardrec/experiments/journal_readback.py': 'd383c36bb6049338f999ea122722a151e8a893cb9061e1b176991e4b89459ccd', 'src/ardrec/experiments/study_cli.py': '4b29ab2e1769fada3185a03224ff7358107bc92b85d8975f566df7198572cd2c', 'tests/unit/test_r294_journal_readback.py': 'b524d8f9a4828b59e8b171c8390fe7ffe4e478fca3cb566162a4e5cc38680f63'}

# R306: explicit reviewed revision of the R294 reader; historical pin preserved.
R306_JOURNAL_PATH = 'src/ardrec/experiments/journal_readback.py'
R306_JOURNAL_BASE_SHA256 = 'd383c36bb6049338f999ea122722a151e8a893cb9061e1b176991e4b89459ccd'
R306_JOURNAL_CURRENT_SHA256 = '06b273b189c791c07ed8b49c7a149a94674959bd99e1da4c8f98322dabc511d7'


# E3.7: exact software revision; historical evidence is not promoted.
E3_7_NATIVE_PATH = 'src/ardrec/persistence/__init__.py'
E3_7_NATIVE_BASE_SHA256 = 'cb6630101f80eb696486d2237ef6d2201160c00dd2a350c8c56f819a3d4ca5c5'
E3_7_NATIVE_CURRENT_SHA256 = 'c8f42c751e6f7c36df8cdbea313b1861b37d4fc667109954292375bc1ba5ceb4'
AL06_NATIVE_CURRENT_SHA256 = '1a704e80cdc99118321d427d3af55349b62ba9f743cdbd46abb316172bd0c7a6'
AL06_0073_CURRENT_SHA256 = {
    'src/ardrec/coordination/native_analytical_contract.py': '9a76f17c1ca07d1b0143174e23e22369378acbb268633d96e8b6e532fd7ac381',
    'src/ardrec/coordination/native_analytical_semantics.py': '234e27d9e8a666d40395e8af05491ec6df48568e96504da58c646ecdc67d34eb',
    'lab/tests/test_al06_native_semantic_lineage.py': '27c6f9c8a7568df93b5ea319b1496bd1bbe6d09332b37fa554bbfd4992cb4014',
    'docs/AL-06-0073-native-semantic-lineage.md': '1d1c9e26f37493a2e6f1a28579debd4e45e24a98e055a7ccdd8a329c321b9dcd',
    'docs/traceability/dev08-semantic-lineage-v1.json': '97f208f441eeb61269bd8b6df9c733e9eff3a86bd148f2f3268a2445edcf602f',
}
AL06_0074_CURRENT_SHA256 = {'src/ardrec/coordination/native_analytical_semantics.py': '399f70b064be660c6f801089e9f919b9cfd48857d77e3bd65db2c6e270003f81', 'lab/tests/test_al06_semantic_replay_strict.py': 'b2a26a39fa7714b1d982c32c286045691c6fc57ba744e1a3da69be6e2e098fe1', 'docs/AL-06-0074-strict-semantic-replay.md': '69de70430bcc0cf8b43f815f08c00a6409e2781c89c929c9ba772a4efc1f04f4'}
AL06_0075_CURRENT_SHA256 = {'src/ardrec/persistence/__init__.py': '8e0e0d296131a68fbb60d7701956e4c6c1e5e0ed4d81539f4246c485539c105f', 'src/ardrec/coordination/native_dev_query.py': '9b516ebd52c1e67d5fe87239aaff5942bba89b055fb95960ad9ca14b08dbe541', 'lab/tests/test_al06_native_history.py': '202f2b96bdfad20ccd15d9665258573db190bd2d3e9aa27ef7833687bf2aadb5', 'docs/AL-06-0075-native-analytical-history.md': '9a426260184d935156c25e0326869c964f8d9dcead070afd60a7cba76db4d86e'}
AL06_0076_CURRENT_SHA256 = {'src/ardrec/coordination/native_risk_integration.py': '8d6248a9e99f069d7d68f1dbb5767f2c2b368083212d45488914749853316456', 'lab/tests/test_al06_documentary_lineage.py': '30d0d69bcad858f0e639b7fc2644cc0417df67d748e8dac79325b3712a98cc5d', 'docs/AL-06-0076-documentary-lineage.md': 'e784a1653019e91e35a590b473b7fa4606caba43671a39bc85fe6019eb6bd819'}
AL06_0077_CURRENT_SHA256 = {'src/ardrec/coordination/native_analytical_semantics.py': '8624a4b253c5559191b9d830f6f6a9ae3d4b3667de3f9024935d9ffd930ea712', 'src/ardrec/persistence/__init__.py': '3dbbeacdd99d850cbb651158d338bf262edae31bcd0390a7448a5521c8b799e9', 'src/ardrec/stopping/ordinary_closure.py': '7cf2ed2c8e651a7adcf2b6e9c8ffb9ab9b4662fb11705366ad1e8ea4e757e4d2', 'lab/tests/test_al06_native_convergence.py': '996d6233c6330cd5d1b35f6aeefea69c5b82ddb03fd90500faaf88652e8f62d4', 'docs/AL-06-0077-exact-convergence-lineage.md': '15c6aa4da918590a67a43560e032622fa414b99136eba77a422b6096d1b0d803'}
AL06_0078_CURRENT_SHA256 = {'src/ardrec/coordination/native_dev_query.py': 'cad00e0251969c98db08121230c4d1657f317b29be74d5c6768cf7f728b3a5df', 'lab/tests/test_al06_retained_cycle.py': '0feb067a06c5a328ddca05fce4da1fcdc7544033eb6c607bb43d549ba045d1cc', 'docs/AL-06-0078-retained-analytical-cycle.md': '090e44284c82b0be6c619436d54be247ea4ff613e7365e63e65b80fcf036b382'}
AL06_0079_CURRENT_SHA256 = {'src/ardrec/evidence/native_support_integrity.py': 'dd40ca70fae914f5bbaad817ca39b80a54f3014e82aecce708b2c30cf77815b3', 'src/ardrec/coordination/native_receipt_material.py': '9c5687e98bea5f41bc7f9b57cc2faf65c3f0d538754d1c79754ebb43acba023f', 'lab/tests/test_al06_compound_material_replay.py': '6923904c94b015b2280854bfc800aec541ab706d619d48b01bf8a9a65116339e', 'docs/AL-06-0079-compound-material-replay.md': 'aa97cda2729665159394995133bbeb76c5b9158de164b05b9217429eaee866f3'}
AL06_0082_CURRENT_SHA256 = {'src/ardrec/coordination/native_dev_query.py': '9f2c9bc6c58180d8ad689d8ed3285a7c1bb08268e20bf514106fb0c24160d8e6', 'lab/tests/test_al06_frozen_agenda.py': '3dfd2b82a7b6e4638e4b1ba4a4cd74a2dcd4ed7cc58f1483db3b96a5cf220675', 'docs/AL-06-0082-frozen-agenda.md': '2ce8a2c76441fe2f61a5e98eb1b71f7248e96e9ad56fa590c0fa997ecddb7e56'}
AL06_0083_CURRENT_SHA256 = {'src/ardrec/coordination/integrated_analytical_cycle.py': '48b278622eabfc51be3dd866bd790eeb04698264356a6089356fb2e70fc73502', 'src/ardrec/coordination/native_dev_query.py': 'ba2eaa7357dabfb9eac113210be2d3a06c05efcbe9f7c75540a1c14944c31771', 'lab/tests/test_al06_frozen_trajectory.py': '923f58b717c839360b8feb6dbb0f20217a093f921f50abc53690bbd287efdc27', 'docs/AL-06-0083-frozen-model-trajectory.md': '5e9589ab5e9682abf63c7585a5f4de22a54fdb0acfa7a43c108f211ce8b1bf4e'}
AL06_0084_CURRENT_SHA256 = {'src/ardrec/analytics/model_projection.py': 'df51e3b3eb4de452d58548a2a298f5d46b78fd59316cd14401f2ff44c7a2e01c', 'src/ardrec/coordination/integrated_analytical_cycle.py': 'f73dd0dcc094205f7fbd2440888e7111beeea976ad7a857c4d87119db6aad041', 'lab/tests/test_al06_frozen_archive.py': '249a503051de9a9c7a4be37984f9dc4a6347a79026e413f0ff66b6e2b283da2d', 'docs/AL-06-0084-frozen-model-archive.md': 'b3c624f9a5f3d41f9bcf92ba0653f3017fcd8ed12803001919f5ff47085c927d'}
AL06_0085_CURRENT_SHA256 = {'src/ardrec/persistence/analytical_archive.py': '5b8a61052b24d25ec18f0a85ed8c7df676a6fc9a23053a8224f6d8f0bdaec167', 'src/ardrec/coordination/integrated_analytical_cycle.py': '56cff1898af23de6316bfb4294e6b23cbbd821ab5a5a2904beee52e4fbe2236b', 'src/ardrec/coordination/native_dev_query.py': '2288ec2082b382f5595a744f5daf804bef57a83bdc620da19c262fc599907793', 'lab/tests/test_al06_model_batch.py': '9e061e54a34c9c2d09750c5bbce215cd3184e98c22a9c2002e8a5929596de240', 'docs/AL-06-0085-native-model-batch.md': 'ac0081510520155bfb4b25e40a661fcb66e37b2d8bc0cce512f95e31184a9f68'}
AL06_0088_CURRENT_SHA256 = {'src/ardrec/coordination/native_dev_query.py': '15dc125ba6d2a01efc317d5248a529111bb79eedf9d94b0e44889951c9bb521e', 'src/ardrec/coordination/native_risk_integration.py': 'ee96a5dffbc002184b0e4d8e1cd783f0e60b09b114722d00701e0828bf34f28d', 'lab/tests/test_al06_native_recovery_checkpoint.py': '8846bb5bf1ae6cfca21507c45453bf2ef81bc7381b0f770e8c799d4c4b2fc546', 'docs/AL-06-0088-native-recovery-checkpoint.md': 'a2c3c618bd705fd94b49c6a32326166a891f509e522f5cf6aeeeae3ca60786c4'}
AL06_0091_CURRENT_SHA256 = {'src/ardrec/coordination/native_admission.py': '4cf6c98a22cd043a9ca99b632303c6520430cd22432e79439d503f0a209d2495', 'lab/tests/test_al06_candidate_contract.py': '2b25ee36438e6c51872539291410319b52bf98bed9e0ddafcee58a3ed0550775', 'docs/AL-06-0091-receipt-bound-candidate-contract.md': '2896b0a12ebc996dabfb7013ce3aaf7976d5ccf0f0aaeb1dd4223207b7167a96'}
AL06_0092_CURRENT_SHA256 = {'src/ardrec/coordination/native_admission.py': 'f2ebf93e61824e505bf7fc652a5a8f3b9e12bbb6601badee68940d1c1f47cb28', 'lab/tests/test_al06_attested_candidate.py': 'bbdc95da448dae801506d75f1f74dc0e1ac5fb9c795b83d6e045df29af37d6b2', 'docs/AL-06-0092-signed-assessment-handoff.md': '56746478f8b7c29e15344480be864eca80005939e9aa030aaf004169c00e845d'}
AL06_0093_CURRENT_SHA256 = {'src/ardrec/coordination/native_admission.py': 'ade16a4df13ea4741e9e65056bc0d1031f61c445db17480aefe008eefb094b77', 'src/ardrec/coordination/integrated_analytical_cycle.py': '9e417115480c1ac0b7bb279eed18594755dc3ec6d966888db8f04052d2f66a17', 'lab/tests/test_al06_attested_transaction.py': 'f812f36f5051626aac97b9af978707a68cd3c8176f5b06ff60585cd24c75be66', 'docs/AL-06-0093-attested-model-transaction.md': '2fdfeaf59c05f0bdab90f89c6939604120079f8ddab72d1d1f0a0a1e15f6a8fb'}
AL06_0094_CURRENT_SHA256 = {'src/ardrec/coordination/native_admission.py': '9693887cefeb5f2d0e9b240ba57f058b6101be3d7aa7e279bd6e25b3377553e6', 'src/ardrec/coordination/al07_assessment_contract.py': '9b92cdcab789664a2a4acf72fa894bd747768c2881821ee509ba77db9ae8c2ed', 'lab/tests/test_al07_assessment_contract.py': '6666a278ad5f0a7a25fe82bc2770e51c6759aa6d2e15767800eaabd2f37df9a9', 'docs/AL-06-0094-al07-read-assessment-producer.md': 'c22f04bb67788cf71131959c118fc93547cfaea8a193a6deb7a45773fdc2569c'}
AL06_0095_CURRENT_SHA256 = {'src/ardrec/coordination/al07_assessment_contract.py': 'c37a508a53296477973a221e539dfbf0ce3213877d8e928c47a4cb06cee0d520', 'lab/tests/test_al07_numeric_transition.py': '3b9d5d17fb537ae76cde26fbc2fbe6e3ab84272430a1067eba1ffb29c853ee60', 'docs/AL-06-0095-native-numeric-transition-preview.md': '583ed3f5959f7b4ff750e0f07e567fc02d398f3e801540d40f2eb637cf59a6f4'}
AL06_0096_CURRENT_SHA256 = {'src/ardrec/coordination/al07_assessment_contract.py': '91eac57c0ecd6e25f3d4f633eb840c47a9211dd260eabac49fb2de4a73775f96', 'lab/tests/test_al07_semantic_successor.py': '630b6fc51856ac06580e870cdf29c19728fbf3c3c148f8599436b3d0a18c1c51', 'docs/AL-06-0096-native-bound-dev-successor.md': '4b28df31f41caedb32de018606f1686f418eef3a942300c4eabe8de2fae607ee'}
AL06_0090_CURRENT_SHA256 = {'lab/tests/test_al06_vertical_acceptance.py': '2698345ca7dedb1cf11b69beb8484d8a948f623c569c8813d734982633ab4779', 'docs/AL-06-0090-vertical-software-acceptance.md': '4e01475bd7bb39c850e76369881790f731492f48aa5c641eadf90f042da64f59'}
AL06_0089_CURRENT_SHA256 = {'src/ardrec/coordination/native_dev_query.py': '61abfefd84e057a87169e94d626f6535b666c544eb5ce17df8498c537a71d030', 'lab/tests/test_al06_recovery_successor.py': '3235a7281e0c2125a9eb4275b609608ef14d8f2a3aa6e98e281076d1c88a64a6', 'docs/AL-06-0089-retained-recovery-successor.md': '83ae279f707970ae69489b77b31163eb9832024aadb6dada899b21d03e5b58b3'}
AL06_0087_CURRENT_SHA256 = {'src/ardrec/persistence/__init__.py': 'e415f34d29e1f19a3e5c74fdf307e11da490d65164963b65be90cf71f3a768a8', 'src/ardrec/coordination/native_risk_integration.py': '8a6136a90b4f607b6e8e3bca4cf7465ea39ef8f9961b0c0779afca655c5a84f4', 'lab/tests/test_al06_structural_commit.py': 'c3a4269609c156553d8209a58cc516a1a8e1859523a53d222b03ef0977f6f2a3', 'docs/AL-06-0087-structural-publication-cas.md': 'f202963da3f89112d96d26ab9eef9c702eb93d9674403b3cff2673c25522f42e'}
AL06_0086_CURRENT_SHA256 = {'src/ardrec/selection/greedy_development.py': '8813300f19180cc138e53bdda620633844ac5f6b6e76eb63c4ddda10b3cf2642', 'src/ardrec/coordination/native_dev_query.py': '62e4fc882797336f52df92d2170455d385cd1a0db4591445cdb792def55dfb87', 'lab/tests/test_al06_retained_selection.py': '2451c461f6e509905856d199c7a8f27814ca54bea56016c3a3561cdbde63ea6c', 'docs/AL-06-0086-retained-selection-recovery.md': 'd844014bb78e70812b911a0656d1c9b13b927472c5c47e887156da1a9b0d2c1f'}
AL06_0081_CURRENT_SHA256 = {'src/ardrec/coordination/native_dev_query.py': 'f973e3763997f0aa7b82d71fc5049203882c47508b8edc77d2134dc55d12e460', 'src/ardrec/coordination/native_risk_integration.py': '683e12d6563e0fc1b7a41b6395ff6551194235e8b6efed62056aa06756a9bc56', 'src/ardrec/initialization/rule_preflight.py': 'a71d37d381d02224c2f9bc20316bbb58648bf1479abeaf9fc188c8605b95df54', 'lab/tests/test_al06_frozen_calculation.py': '1a5af612dba2eb843783211fa28ba21dcd0d4bdfa18ac27b3379968364c4bcea', 'docs/AL-06-0081-frozen-calculation.md': 'b3ea0110fc7ebdd042bcb152ce8a58a2f3feaa0be6f6cc3ccb86baa0440b5ac6'}
AL06_0080_CURRENT_SHA256 = {'src/ardrec/coordination/native_dev_query.py': '77eabcecf1c87602945a4a6372cb89dc49474141636457ae40a18727184f3311', 'lab/tests/test_al06_native_rule_binding.py': 'eecbf18014db699fa5fca464f969ecddc28759a6577ce9e681f025c3ee721645', 'docs/AL-06-0080-native-rule-source-binding.md': '47af4bc2d628170c2f6a1c474f7add29f7c4b2585ac5f36a587c6a1b078238fd'}
AL06_SOURCE_SHA256 = {'lab/tests/test_al06_evidence_lifecycle.py': '971dd1295db95335d73b88669c43355461ede475395a18c414292db5f71e092e', 'lab/tests/test_al06_native_consumers.py': 'fdf971f730ceb1e6ed7176c41042cbb572c065435159989249d293cdc770b909', 'lab/tests/test_al06_native_risk_integration.py': '7b2643014d737ee2115228cd631f5e345ea4ad17e61c86344ca1cad302fa53c7', 'lab/tests/test_al06_native_semantics.py': '4cc3475eef2bb8e93b2e1841140b1b7e057b0bfb2ad5dc708ed909460e963334', 'lab/tests/test_al06_reconciled_provenance.py': 'eac3404902a7523d2804df8d256f351efcbeee051c64996e04471617bad21fe9', 'lab/tests/test_al06_review_semantics.py': '9d38061352427e4844a737d54ba5dc903a32287cf579d798dd812817ca55a863', 'lab/tests/test_al06_reviewed_preparation.py': '90c9de42b0b13a26a5fe9020c33f86b9a73e9953e7299d1858f0741debf430f7', 'lab/tests/test_al06_reviewed_result.py': '7ee2c3c9b151d006747062846fd996332dbb4b5b4f250f57522cd69773644276', 'lab/tests/test_al06_semantic_publication.py': '6167872f4235e0de1afc8f842df50ccbc7725926216a466a8a552b96b47c2d60', 'src/ardrec/coordination/analytical_semantic_contract.py': '5f67e42498d8e245a130af1076180faf7eb1ae457783d3250736b153bd70322f', 'src/ardrec/coordination/durable_source_guards.py': '421432c11a38517eb35b850b4c74bf369237d94730696891ac4d99d544c54dd6', 'src/ardrec/coordination/e3_analytical_state_contract.py': 'f15eae3aa6e8322ed93da34ed9a6202f8b774ca56af446ba99942b21113bc8d2', 'src/ardrec/coordination/e3_native_semantic_contract.py': '2ff4eb5cdee67ab71b1a0db72a52e1b44d403a5e0b2e5f28bf9a1c630df58ea7', 'src/ardrec/coordination/native_analytical_consumers.py': 'fda6849d79332e5638f65a7be6babd001e16b31e76606b075787d873656ab5c7', 'src/ardrec/coordination/native_analytical_contract.py': 'f2bf75776592f39f7516d67b9f63d893a138cfe65a0f9c58e71e286e82a74085', 'src/ardrec/coordination/native_risk_integration.py': '2a22d679a9b78a2121b336b8910a5c7fbfb3656f03d392fbe37bb2afaf033496', 'src/ardrec/evidence/native_evidence_lifecycle.py': '53ce309d57f21bae63cb1ec249eb88aee2d8abd6605b17cc2473ba911b890dbb', 'src/ardrec/evidence/native_evidence_provenance.py': 'e7b82e3012f226aadc461ad4132418e0e200e48007190d5ca9af432e4cc431ca'}
# AL-06-0030-R6: current reviewed source revision; preserve original AL06 pins.
# Documentary software coverage only. No operational or scientific acceptance.
AL06_0030_REVIEWED_COMMIT = '3ffae8c6af3ae892a8007d467b831047f9d0d91f'
AL06_0030_HISTORICAL_SHA256 = {
    'src/ardrec/coordination/native_risk_integration.py': '2a22d679a9b78a2121b336b8910a5c7fbfb3656f03d392fbe37bb2afaf033496',
    'src/ardrec/evidence/native_evidence_lifecycle.py': '53ce309d57f21bae63cb1ec249eb88aee2d8abd6605b17cc2473ba911b890dbb',
}
AL06_0030_CURRENT_SHA256 = {
    'lab/tests/test_al06_read_lifecycle.py': '98730f5a419b9e429003b47b4628430523904d279d076bfd50dc824f4b4071d9',
    'lab/tests/test_al06_read_replay_cost.py': '6d927ca2193dd093393a219f2fdd53e27ec5f1933b4049fe40c2339aaf56eb9f',
    'src/ardrec/coordination/e3_evidence_chain.py': '0495e04646c6d860759450372e03c3ece88f346d23d9d38fcc9a7bd16d881287',
    'src/ardrec/coordination/native_admission.py': '8ff950ff4bb29af1545835589a0fe57498cefca4c86836d23c487721689dd87b',
    'src/ardrec/coordination/native_family_material.py': '2e4568d07d62618c5f2d82685f7d76d73e79097707bce49f5634f077dd4a1e25',
    'src/ardrec/coordination/native_risk_integration.py': '0797dd127b3fe76fc47483c3c0d978de39e269c66c1dae419c876a93ed13ca31',
    'src/ardrec/evidence/native_content_review.py': '6b985289958186f6417393eefec2604b5359389657b5f932465d48c786921eb3',
    'src/ardrec/evidence/native_evidence_lifecycle.py': '979b30ca1a91bf14d6a97db96487f4b52ecd35a89d1030bfc47a7ee00888dce6',
    'src/ardrec/evidence/native_family_review.py': '35e3deaf6e94e3c244fa026cee2fb37033c846e90542a1847dce32e1a0dc9269',
}

E3_7_SOURCE_SHA256 = {
    'src/ardrec/persistence/generation_custody.py': '312ba869d4259ff4dad5713041d5c47a97fcf9f13fc767afed40bb02edc77afd',
    'src/ardrec/persistence/tpm_nv_custody.py': '88bce68c621880b93fc63bc0e6e23113eea59fcd3ec01826d1c8b7ce853a4a94',
    'tests/unit/test_custody_analytical_integration.py': 'c44a98268d2cfbbe189090011b623095818b86cce238e3651245187a5c924928',
    'tests/unit/test_generation_custody.py': '0e7f0ef41eb6384155b359892a102827fc39653007c4684678fb8b3a9f5e54ab',
    'tests/unit/test_native_generation_custody.py': '806c8c8120ee809bb088034da48c5a40ea41ad624d48198ff46851538e416950',
    'tests/unit/test_tpm_nv_custody.py': 'd5d98fa8dd612331e663a6ed67ff74f57597bc271c65fc7e2632348eb867266a',
}
E3_7_TEST_IDS = frozenset({
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_legacy_head_retains_format_and_reopens',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_marker_removal_does_not_downgrade_head',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_missing_pending_snapshot_blocks_extension',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_pending_analytical_publication_retry',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_pending_strict_publication_lost_ack',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_strict_counter_receipt_binding',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_structural_snapshot_binding_across_all_heads',
    'test_custody_analytical_integration.CustodyAnalyticalIntegrationTests.test_wrong_snapshot_rejected_without_new_intent',
    'test_generation_custody.GenerationCustodyTests.test_altered_intent',
    'test_generation_custody.GenerationCustodyTests.test_concurrent_lock',
    'test_generation_custody.GenerationCustodyTests.test_divergent_anchor',
    'test_generation_custody.GenerationCustodyTests.test_failure_before_extend',
    'test_generation_custody.GenerationCustodyTests.test_finalize_requires_observation',
    'test_generation_custody.GenerationCustodyTests.test_formula',
    'test_generation_custody.GenerationCustodyTests.test_genesis',
    'test_generation_custody.GenerationCustodyTests.test_identity_drift',
    'test_generation_custody.GenerationCustodyTests.test_lost_ack',
    'test_generation_custody.GenerationCustodyTests.test_no_duplicate_extend',
    'test_generation_custody.GenerationCustodyTests.test_no_hardware_backend',
    'test_generation_custody.GenerationCustodyTests.test_no_overwrite_genesis',
    'test_generation_custody.GenerationCustodyTests.test_no_second_pending',
    'test_generation_custody.GenerationCustodyTests.test_pending_before_extend',
    'test_generation_custody.GenerationCustodyTests.test_reject_head_reuse',
    'test_generation_custody.GenerationCustodyTests.test_reject_wrong_sequence',
    'test_generation_custody.GenerationCustodyTests.test_rollback_head',
    'test_generation_custody.GenerationCustodyTests.test_rollback_ledger',
    'test_generation_custody.GenerationCustodyTests.test_roundtrip',
    'test_generation_custody.GenerationCustodyTests.test_second_event',
    'test_generation_custody.GenerationCustodyTests.test_unanchored_head',
    'test_native_generation_custody.NativeCustodyTests.test_all_head_updates_not_only_generations',
    'test_native_generation_custody.NativeCustodyTests.test_corrupt_candidate_not_extended',
    'test_native_generation_custody.NativeCustodyTests.test_genesis_orphan_without_intent_not_promoted',
    'test_native_generation_custody.NativeCustodyTests.test_genesis_reopen_and_no_legacy_bypass',
    'test_native_generation_custody.NativeCustodyTests.test_legacy_store_explicit_binding_not_allowed',
    'test_native_generation_custody.NativeCustodyTests.test_native_writer_exclusion',
    'test_native_generation_custody.NativeCustodyTests.test_pending_genesis_recovery',
    'test_native_generation_custody.NativeCustodyTests.test_pending_retry_and_lost_ack',
    'test_native_generation_custody.NativeCustodyTests.test_process_kill_after_extension',
    'test_native_generation_custody.NativeCustodyTests.test_rollback_head_rejected',
    'test_native_generation_custody.NativeCustodyTests.test_tampered_intent_not_extended',
    'test_native_generation_custody.NativeCustodyTests.test_visible_head_before_finalize',
    'test_native_generation_custody.NativeCustodyTests.test_wrong_expected_head_blocks_pending_recovery',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_digest_length',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_divergence',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_dynamic_name_and_static_pin',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_expected_no_repeat',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_forbidden_attributes',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_malformed_wire',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_native_intent_mismatch',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_previous_requires_review',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_public_changes_during_read',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_read_error_and_no_authority',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_required_attributes',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_unwritten_genesis',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_unwritten_non_genesis_rejected',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_unwritten_success_rejected',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wire_exact',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_written_genesis_expected',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_written_genesis_zero_is_not_unwritten',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_algorithm',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_handle',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_name',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_pin',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_policy',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_size',
    'test_tpm_nv_custody.TpmNvCustodyTests.test_wrong_type',
})
E3_7_TEST_MODULES = tuple(sorted({x.split('.')[0] for x in E3_7_TEST_IDS}))


AL07_SOURCE_SHA256 = {'crates/ardrec-executor/examples/al07_reconciliation_worker.rs': '72b1675775ce08a0b8147df36e730b453fc475650dc74a1e338eb3897bcdebbf', 'crates/ardrec-executor/src/reconciliation_transport.rs': '215308f9a34374b8100237c84c4e9368d83fd7a08e2a0116e9e5a654b467bf64', 'lab/tests/test_al07_frozen_reconciliation.py': '42fba57ad98b0d0d9b51cf1d200b5e436891569dd4c18c63c577cd4ffc29a26f', 'lab/tests/test_al07_live_peer.py': '79e8347053b23fd37e0b45fe3f634a8eb38c2f7d6976f596f051f66b967de5d0', 'lab/tests/test_al07_supervised_reconciliation.py': '10200f21880fabf6ab22ca44434cb78aac68667e3cfdcf55c469289d7df5edb6', 'src/ardrec/frozen_reconciliation.py': 'd849c2a84eb158e5167c44678f36c1ae993545557f6f802b060034e7cbf65522', 'src/ardrec/live_peer.py': 'e992eda4357a63016533c413ec653b4fe266ea2f40237c92b67b950a02df0503', 'src/ardrec/reconciliation_transport.py': 'cb64dc54506a0319acd66790d19f97debeb1caa8f3fc32b919819e94a0028102', 'src/ardrec/supervised_reconciliation.py': 'ae103a86dd654b1081cc6e8b9d436d49b6ca6226a905cdd87574d89f44dcadc4'}
AL04_SOURCE_SHA256 = {'crates/ardrec-executor/Cargo.toml': '1976b01e9bb1a32d1e929c244314fa0e254e27063a3c39a4c11f09a63fc353f5', 'lab/tests/test_al04_clock_archive.py': 'f7a967055187fa7146942564940e10bc68035b2c12a8a7a8a0c39cc6d5131071', 'lab/tests/test_al04_clock_review.py': '6e9df43e08c3eb8f19fd4241361b230c487279ba08f3f72a9d81886fd21033ba', 'lab/tests/test_al04_protocol_rejection.py': '7dfe8a98a1c1286802540e4d131496c5ad165a5f431f2f3287b624702209f5b2', 'src/ardrec/clock_archive.py': 'e8c35ecfe9c256e7788cb1dec27e4ee24ecac97f6999aa80727a250720285ea1', 'src/ardrec/clock_review.py': '43115734d44141e43c994261d5ca39b5c21f65cc76400f26bef6257c21f62f74', 'src/ardrec/protocol_rejection_archive.py': '204d43bede821b16d901cfd24f3a6a7661bd054efb31f9cfbb05ea01c2997cbc'}
AL07_TRANSPORT_BASE_SHA256 = "5a4736e67dd50a51d04ba6adbe310e2da361f8283e4dab8bdb9d486bbefea96d"


AL07_RUST_TRANSPORT_BASE_SHA256 = '2b88aa3dfbc692557a9f712d3efab9171996f8023674f3b4ac13b996bcc05401'


# CII-DEV-0069-R02: exact successor identities from signed checkpoint 20.
# Historical registries and prior review maps remain unchanged.
# These identities establish software traceability, not operational acceptance.
CII_REVIEWED_CHECKPOINT = '1eb6811fa919ca23d2769b44a3b0ad74c21114e5'
CII_PREVIOUS_BASE = 'c5d7eb8ddf8be4f9266f4e02bb8c2de23003b2d0'
CII_SOURCE_SUCCESSORS = {'crates/ardrec-executor/src/timing.rs': ('18190ea3ff2bccbe9a62d58dc977da14b191b3f2a1663f8e5f0972bfe5edbbfa',
                                          '750ece27b42e04a33fd6757e9263d79f507da2417062bacab8575ed03d487556'),
 'lab/tests/test_al04_clock_archive.py': ('f7a967055187fa7146942564940e10bc68035b2c12a8a7a8a0c39cc6d5131071',
                                          '8a37900964a1aaae8343955a65a6f280c0609924d97f41be4d34fad685e02154'),
 'lab/tests/test_al06_dev_binding.py': ('3e7c7d65738cde9f4bd01a9193095d554cd7863facf7aa5ca037d1ad2ac2dea6',
                                        '209a0cf2a02598ce50875dffd90b6b97edde82ee836899f1e1acf41f93fff175'),
 'lab/tests/test_al06_read_lifecycle.py': ('53dfd3ff2d8e854d7d7114b6e386a377bfe6461d567eae5073427e4a15d1561e',
                                           '16333103e01080b792856f19ef47bb3040c22cab811862b66a7b2d493dc23c4c'),
 'lab/tests/test_al06_recovery_successor.py': ('3235a7281e0c2125a9eb4275b609608ef14d8f2a3aa6e98e281076d1c88a64a6',
                                               '1acf7407eaabaa81630f7816b405db297cba83065d0f4daa768dbf409f795240'),
 'lab/tests/test_al06_reviewed_result.py': ('7ee2c3c9b151d006747062846fd996332dbb4b5b4f250f57522cd69773644276',
                                            '3602232730be772108582ab011a42f9637eb17ec76b2c713814e17d93e07a53c'),
 'src/ardrec/__main__.py': ('1e7b7efdc02bfdd5ff9d7a8ff89d31f6f775bac7383a60956f34c0302b977c65',
                            'c12c7144cdb2e95159516fa2ee20dfebd93d60e2f704e2432e48efb099e03046'),
 'src/ardrec/clock_archive.py': ('e8c35ecfe9c256e7788cb1dec27e4ee24ecac97f6999aa80727a250720285ea1',
                                 'e67cc4557785b90197dd52f75e453f2da45faaeb85eed2dd5ffc628b4818abde'),
 'src/ardrec/coordination/al07_assessment_contract.py': ('91eac57c0ecd6e25f3d4f633eb840c47a9211dd260eabac49fb2de4a73775f96',
                                                         '5a8b29962e5d9985acb5e351c48b726e5962d34d220b928a2764bdfe3431e988'),
 'src/ardrec/coordination/integrated_analytical_cycle.py': ('9e417115480c1ac0b7bb279eed18594755dc3ec6d966888db8f04052d2f66a17',
                                                            '18f09c17782120f29b1aca53d1b07b32427a113a2a0ff951c69f26b90cd435c2'),
 'src/ardrec/coordination/native_dev_binding.py': ('1b8c9bd2393079b6f7cdc36c50358ff684cb00ba8d7a203573554e40862fd977',
                                                   '5876663e2c61f095cff6a0b673be982cb82d5cd176c40aca4c11dc9f7f236a40'),
 'src/ardrec/coordination/native_dev_query.py': ('61abfefd84e057a87169e94d626f6535b666c544eb5ce17df8498c537a71d030',
                                                 '138377329a09633432589eef982f3bd31bf4a23141b4b3463cd8ea2480cccb52'),
 'src/ardrec/coordination/native_risk_integration.py': ('ee96a5dffbc002184b0e4d8e1cd783f0e60b09b114722d00701e0828bf34f28d',
                                                        '5b9e9642777a566bd7686554d602110bb43dd8a346efec59cb115876c4ef84f7'),
 'src/ardrec/evidence/native_evidence_provenance.py': ('e7b82e3012f226aadc461ad4132418e0e200e48007190d5ca9af432e4cc431ca',
                                                       'b109553375935a2e0579b16d098a8ab3496b4e63b687119812f1700e7b2ccf59'),
 'src/ardrec/evidence/native_support_integrity.py': ('dd40ca70fae914f5bbaad817ca39b80a54f3014e82aecce708b2c30cf77815b3',
                                                     'dc7d13fb40a61f9060360675b7bc8a9f4c9261a37ccdb6919dfdb15d9df4085b'),
 'src/ardrec/frozen_reconciliation.py': ('d849c2a84eb158e5167c44678f36c1ae993545557f6f802b060034e7cbf65522',
                                         'ef4f2a5b03ba14a49774cc792438f63f914e9e62b2097799cba091b06a5c6dc3'),
 'src/ardrec/persistence/__init__.py': ('e415f34d29e1f19a3e5c74fdf307e11da490d65164963b65be90cf71f3a768a8',
                                        '3bdbf411dcbc59cafc4f96093cfd3bb3a1c0385d2489f741d42e6cdbd58d4ac2'),
 'src/ardrec/persistence/analytical_archive.py': ('5b8a61052b24d25ec18f0a85ed8c7df676a6fc9a23053a8224f6d8f0bdaec167',
                                                  '0730c95b94004265c3769138f032c291384edc0a5b5173ac38a2b072654bb0b8'),
 'src/ardrec/protocol_rejection_archive.py': ('204d43bede821b16d901cfd24f3a6a7661bd054efb31f9cfbb05ea01c2997cbc',
                                              '004648430fe811d68a76e12ce5597550fde994b88b2e48aee556819194241a85'),
 'src/ardrec/supervised_reconciliation.py': ('824af7d2538c5e3f4aba1a4e52e8d2ef2a46e7eed78eafcc384b022ac682e007',
                                             '281538da4c1354c21fc88644c4355696de5aa4ea47b73fe355578bc35d7005bc')}
CII_NEW_SOURCE_SHA256 = {'crates/ardrec-executor/src/timing/supervision.rs': 'bc2d1aac601e909b73be380dfd12b047f4924f8578017f9da290ed11c33482a1',
 'tests/unit/test_cii_dev_0062_r02.py': '32b56c27c8bb82380c4225efb4cd547ee1a0331dd6bac3be2056776eb493503b',
 'tests/unit/test_cii_dev_0063_product_cli.py': 'f435fce9f0fb049739f1a8ac4c52035fa859987b6eb13eb7c35bd8108755a272',
 'tests/unit/test_cii_dev_0065_model_transaction.py': '9ca18a99a3f8f5ca5b22cb340016133b36057f41a1d1ee8a33805bda9eabf566',
 'tests/unit/test_cii_dev_0068_retained_root.py': 'ab7097f48530730c4ad3934b2aa5935cb53fea7b13db81a37f218ce15bd4ada7'}
CII_PYTHON_IDS = frozenset(('test_cii_dev_0062_r02.NativeIntegrationTests.test_native_kernel_cut_fixture',
 'test_cii_dev_0062_r02.NativeSchemaRegressionTests.test_declared_cycle_calls_native_validator',
 'test_cii_dev_0062_r02.NativeSchemaRegressionTests.test_missing_declared_cycle_and_promotion_are_rejected',
 'test_cii_dev_0062_r02.NativeSchemaRegressionTests.test_report_without_analysis_is_not_given_an_envelope',
 'test_cii_dev_0062_r02.NativeSchemaRegressionTests.test_report_without_cycle_uses_native_digest_not_cycle',
 'test_cii_dev_0062_r02.NativeSchemaRegressionTests.test_safe_diagnostic_distinguishes_stage_and_kind',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_cut_three_rows_no_promotion',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_exact_pinned_json',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_identity_tamper_even_resealed',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_independent_errors',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_manifest_rejects_tampered_member_and_symlink',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_model_navigation_wrap_and_a3',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_model_nonpromotion',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_model_projection_real_fields_and_redaction',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_promotion_even_resealed',
 'test_cii_dev_0062_r02.SourceAndViewTests.test_review_scope_tamper',
 'test_cii_dev_0063_product_cli.ProductTests.test_numeric_exact',
 'test_cii_dev_0063_product_cli.ProductTests.test_numeric_reject',
 'test_cii_dev_0063_product_cli.ProductTests.test_summary_boundaries',
 'test_cii_dev_0063_product_cli.ProductTests.test_summary_partial_no_promotion',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_drift_before_install',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_mode_conflict',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_native_pin_mismatch_before_archive_open',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_pinned_install_calls_native_archive',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_plan_mismatch_no_write',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_plan_never_installs',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_readback_mismatch',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_recovery_is_explicit',
 'test_cii_dev_0065_model_transaction.ModelTransactionTests.test_reject_operational_promotion',
 'test_cii_dev_0068_retained_root.RetainedRootTests.test_explicit_directory',
 'test_cii_dev_0068_retained_root.RetainedRootTests.test_missing_and_file_rejected',
 'test_cii_dev_0068_retained_root.RetainedRootTests.test_relative_traversal_and_root_rejected',
 'test_cii_dev_0068_retained_root.RetainedRootTests.test_symlink_and_ancestor_rejected',
 'test_cii_dev_0068_retained_root.RetainedRootTests.test_unconfigured'))
CII_PYTHON_MODULES = frozenset(x.split('.')[0] for x in CII_PYTHON_IDS)
CII_RUST_TEST_PATH = 'crates/ardrec-executor/src/timing/supervision.rs'
CII_RUST_TEST_IDS = frozenset(('exact_interval_bounds', 'suspend_and_utc_jump_are_distinct', 'invalid_intervals_rejected', 'changed_process_is_not_promoted', 'changed_boot_is_not_promoted', 'failed_origin_is_not_promoted'))


def cii_successor_digest(path, previous):
    revision = CII_SOURCE_SUCCESSORS.get(path)
    if revision is None:
        return previous
    require(previous == revision[0], 'Huella predecesora CII alterada: ' + path)
    current = revision[1]
    if path == 'src/ardrec/persistence/__init__.py':
        require(current == '3bdbf411dcbc59cafc4f96093cfd3bb3a1c0385d2489f741d42e6cdbd58d4ac2', 'Huella CP36 de persistencia alterada')
        current = 'cfdf58aee585e8732d9fd6b0af442ade019d856d15b0e50bc61e73152f9cac10'  # CII-DEV-0087 prepared genesis successor
    return current


def verify_cii_inventory(root, observed):
    for path, digest in CII_NEW_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
                'Fuente CII modificada: ' + path)
    actual = [x for x in observed if x.split('.')[0] in CII_PYTHON_MODULES]
    require(len(CII_PYTHON_IDS) == 34 and len(actual) == 34
            and set(actual) == CII_PYTHON_IDS, 'Metodos Python CII incompletos')
    return actual



# CII-DEV-0071-B01: separate physical preparation inventory.
# Documentary verification only; never physical acceptance.
PHYSICAL_DEV_B01_SOURCE_SHA256 = {
    'src/ardrec/coordination/physical_dev_preflight.py':
        '850e349886c3c7d575ccc1f16a6a24167a2d228935864adb12472f5e186db040',
    'lab/tests/test_cii_physical_dev_preflight.py':
        '42014be4e8d1de687325fb53db725abbe2010c0235959a585426f6ea5e1dee6b',
}

PHYSICAL_DEV_B01_METHODS = frozenset((
    'test_authority_promotion_rejected',
    'test_changed_pin_rejected',
    'test_expanded_scope_rejected',
    'test_pilot_overlap_rejected',
    'test_source_drift_rejected',
    'test_valid_documents_remain_blocked',
    'test_wrong_checkpoint_rejected',
))



def verify_physical_dev_d02(root):
    """Reviewed D02 preparation extension; not system or experimental acceptance."""
    import ast
    pins = {'crates/ardrec-executor/examples/physical_dev_preparation.rs': 'ccb522558baa27b49012dafd237130c7d0fc865442950d930fd61b26c5c5a7fa', 'lab/tests/test_cii_physical_dev_successor.py': '0e4f333a6985e9b88be89ba36bc224fdc4238bbe83f8bce472b6b04faf913804', 'src/ardrec/coordination/physical_dev_successor.py': 'e9311c6262e5ddaa55d65043775398b10b865a13c2a833682e8f237d62a3114e'}
    expected = ['test_authority_promotion_rejected', 'test_boolean_integer_confusion_rejected', 'test_boundary_valid', 'test_budget_promotion_rejected', 'test_endpoint_cross_segment_rejected', 'test_endpoint_valid', 'test_missing_boundary_rejected', 'test_native_guard_remains_blocked']
    for path, digest in pins.items():
        require(
            hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
            "Fuente D02 modificada: " + path,
        )
    source = relative(root, 'lab/tests/test_cii_physical_dev_successor.py')
    tree = ast.parse(source.read_text(encoding='utf-8'))
    classes = [node for node in tree.body
               if isinstance(node, ast.ClassDef)
               and node.name == 'PhysicalDevSuccessorTests']
    require(len(classes) == 1, 'Clase D02 incorrecta')
    methods = sorted(node.name for node in classes[0].body
                     if isinstance(node, ast.FunctionDef)
                     and node.name.startswith('test_'))
    require(methods == expected and len(methods) == 8,
            'Metodos D02 ausentes, nuevos o renombrados')
    return len(methods)


def verify_physical_dev_b01(root):
    import ast

    for path, digest in PHYSICAL_DEV_B01_SOURCE_SHA256.items():
        raw = relative(root, path).read_bytes()
        require(
            hashlib.sha256(raw).hexdigest() == digest,
            'Fuente DEV B01 modificada: ' + path,
        )

    path = relative(
        root, 'lab/tests/test_cii_physical_dev_preflight.py'
    )

    tree = ast.parse(path.read_bytes())

    classes = [
        node for node in tree.body
        if isinstance(node, ast.ClassDef)
    ]

    require(
        len(classes) == 1
        and classes[0].name == 'PhysicalDevPreflightTests',
        'Clase de pruebas DEV B01 alterada',
    )

    methods = [
        node.name
        for node in classes[0].body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith('test_')
    ]

    require(
        len(methods) == 7
        and set(methods) == PHYSICAL_DEV_B01_METHODS,
        'Inventario DEV B01 incompleto o alterado',
    )

    return len(methods)



# CII-DEV-0071-B04: offline characterization inventory.
# Not effective service characterization or physical acceptance.
PHYSICAL_DEV_B04_SOURCE_SHA256 = {'src/ardrec/coordination/physical_dev_characterization.py': '70379d82c6978b66e3cd0562f7117ab46e1f31c3a1a9db4ccffb2a20d00b3820', 'lab/tests/test_cii_physical_dev_characterization.py': '7e3a251482d90ef7d5e55096aa24073cab6e26d4863ffbb3ddf0f61d34ce1554'}

PHYSICAL_DEV_B04_METHODS = frozenset(('test_authority_promotion_rejected', 'test_bound_inputs_without_numeric_promotion', 'test_common_database_contradiction_rejected', 'test_disk_identity_reuse_rejected', 'test_missing_client_rejected', 'test_missing_server_rejected', 'test_runtime_promotion_rejected'))


# D05-C1: native prepared product view; no operational acceptance.
D05C_VIEW_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_prepared_view.py': '9c4fc025d19264794cace9c0ab746fdf95141e2b4d0efa280e618d10cdb0d2da', 'src/ardrec/coordination/r36_product_cli.py': 'af4d784371f30ebfa7167b98f5e9757c098bb4850b02e48dc827a0314d88b151', 'src/ardrec/coordination/r36_readonly_dashboard.py': '5c14fd347ea33a28207b4cdf100c1915b67024167d516bb62b7555a3d16e58b4', 'lab/tests/test_cii_d05c_prepared_view.py': '30a19b33e9284b8e8295ed1981fc38e7c13a91266132f94a0cc7605f333080ef'}
D05C_VIEW_METHODS = frozenset(('test_authority_promotion_rejected', 'test_binding_drift_rejected', 'test_cli_routes_same_report', 'test_config_drift_rejected', 'test_cross_execution_rejected', 'test_exact_native_projection', 'test_integrated_drift_rejected', 'test_missing_document_rejected', 'test_native_ceiling_not_promoted_to_budget', 'test_no_promotion_in_outputs'))


def verify_d05c_view(root):
    import ast
    for path, expected in D05C_VIEW_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente vista DEV D05-C alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_prepared_view.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CPreparedViewTests']
    require(len(classes) == 1, 'Clase de pruebas vista D05-C alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == 10 and set(names) == D05C_VIEW_METHODS, 'Inventario vista D05-C alterado')
    return len(names)


# CP36 session projection; no physical acceptance.
CP36_SESSION_SHA256 = {'src/ardrec/coordination/cp36_session.py': '635b69bd33805935f4ba5f0f5653d9dc99675a26feb3a952ced39699685b3371', 'lab/tests/test_cii_cp36_session.py': '514278f27568c0c26e6691941987d4b9da32802c6d78c70451af62982e9f9757'}
CP36_SESSION_METHODS = ('test_cli_explicit_route', 'test_cross_identity_rejected', 'test_full_negative_session_and_readback', 'test_lock_excludes_second_writer', 'test_partial_before_first_event', 'test_projection_a3_uses_native_gate_not_frozen_view', 'test_projection_history_contains_only_selected_service', 'test_projection_json_distinguishes_retained_and_session_facts', 'test_projection_replay_uses_recorded_sample', 'test_projection_supports_use_case_manifest', 'test_readonly_host_inventory', 'test_reject_activation_promotion', 'test_reports_have_ten_distinct_algorithm_slots', 'test_tampered_case_rejected', 'test_topology_binds_all_four', 'test_worker_error_preserved')


def verify_cp36_session(root):
    import ast
    for path, expected in CP36_SESSION_SHA256.items():
        if path == 'src/ardrec/coordination/cp36_session.py':
            require(expected == '635b69bd33805935f4ba5f0f5653d9dc99675a26feb3a952ced39699685b3371', 'Huella CP36 historica alterada')
            expected = 'dbe29236d1ca1e5cb76c831e094a50c94d1b12bb7f69e27dd921f854425d14ac'
            # 0087-B: native readback route; preserve the reviewed 0087-A predecessor.
            require(expected == 'dbe29236d1ca1e5cb76c831e094a50c94d1b12bb7f69e27dd921f854425d14ac', 'Huella genesis CP36 alterada')
            expected = '2a90935e696015418d9048ffde3125dba2dec2dce4c647452a6706cdcc25b117'
            # 0087-D: retained receipt route, not dispatch.
            require(expected == '2a90935e696015418d9048ffde3125dba2dec2dce4c647452a6706cdcc25b117', 'Huella readback CP36 alterada')
            expected = 'edaf8dec1a994eac28b7eb3c00a2c927bfc75f2d2a3a3159b2a47977475dbd40'
            # Successor resource presentation only; native case identity unchanged.
            require(expected == 'edaf8dec1a994eac28b7eb3c00a2c927bfc75f2d2a3a3159b2a47977475dbd40', 'Huella conciliacion CP36 alterada')
            expected = 'a73dabce770e1eb2d048c2a69f5cdb233259301cdf85a0222dd2f6c43ae05b2d'
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente sesion CP36 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_cp36_session.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'SessionTests']
    require(len(classes) == 1, 'Clase sesion CP36 alterada')
    methods = tuple(sorted(n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')))
    require(methods == CP36_SESSION_METHODS, 'Inventario sesion CP36 alterado')
    return len(methods)


# CII-DEV-0087: prepared native genesis; no operational authority.
PREPARED_GENESIS_TEST_SHA256 = 'b3215adbb78547ccfcd38186e075d6df7ba151a5f27e27f88f913f61d5338ad8'
PREPARED_GENESIS_METHODS = ('test_existing_store_not_replaced', 'test_genesis_and_recovery', 'test_interruption_after_head_recoverable', 'test_legacy_genesis_unchanged', 'test_no_native_reservation', 'test_no_publication', 'test_reject_pin_before_creation', 'test_reject_promoted_authority', 'test_session_materializes_and_does_not_repeat', 'test_session_refuses_changed_state')


def verify_prepared_genesis(root):
    import ast
    raw = relative(root, 'lab/tests/test_cii_prepared_genesis.py').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == PREPARED_GENESIS_TEST_SHA256, 'Fuente genesis preparada alterada')
    classes = [n for n in ast.parse(raw).body if isinstance(n, ast.ClassDef) and n.name == 'PreparedGenesisTests']
    require(len(classes) == 1, 'Clase genesis preparada alterada')
    observed = tuple(sorted(n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')))
    require(observed == PREPARED_GENESIS_METHODS, 'Inventario genesis preparado alterado')
    return len(observed)


# 0087-B resource lifecycle and native genesis readback: MODEL only.
CP36_RUNTIME_SHA256 = {'src/ardrec/coordination/cp36_resource_lifecycle.py': '1ddd97dfcb308915023d7e24c4807998df9af191b832861a3fda8e6794a5a011', 'src/ardrec/coordination/cp36_genesis_readback.py': '3e5e69c0284c6db566405bb196cffc3b5246fdbfd335c900472245b976bab7be', 'lab/tests/test_cii_cp36_runtime_components.py': '5b4fa62d0574698985ee5e7c651d22622a72ff70f4168af1f75174084b55b0bd', 'docs/development/cp36-runtime-components.md': '9310dafe9670372bdbb0d6c10c8ea3c5f5e454059a58a1c3224d27864355db99'}
CP36_RUNTIME_METHODS = {'ResourceLifecycleTests': ('test_ambiguous_create_cleanup', 'test_cancel_before_start', 'test_exclusive_lab_lock', 'test_forced_close_not_success', 'test_invalid_overlay_path', 'test_journal_tamper_rejected', 'test_network_rejected', 'test_no_restart_after_success', 'test_normal_sequence', 'test_other_disk_rejected', 'test_recover_absent_without_retry', 'test_retained_transform_preserves_boot', 'test_wrong_identity_never_destroyed'), 'GenesisReadbackTests': ('test_cli_reopen_does_not_materialize', 'test_independent_head_pin_rejected', 'test_independent_report_pin_rejected', 'test_monitor_projects_native_head', 'test_native_reopen_preserves_head')}


def verify_cp36_runtime(root):
    import ast
    for path, expected in CP36_RUNTIME_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected, 'Fuente runtime CP36 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_cp36_runtime_components.py').read_bytes())
    actual = {n.name: tuple(sorted(x.name for x in n.body if isinstance(x, ast.FunctionDef) and x.name.startswith('test_')))
              for n in tree.body if isinstance(n, ast.ClassDef) and n.name in CP36_RUNTIME_METHODS}
    require(actual == CP36_RUNTIME_METHODS, 'Inventario runtime CP36 alterado')
    return sum(len(x) for x in actual.values())


# R36 retained monitoring successor; code-only, not physical acceptance.
R36_MONITOR_SOURCE_SHA256 = {'src/ardrec/coordination/r36_retained_monitor.py': 'c25adba5a360dba5395a117535676153966eacc62151f9ed370dae8139a05c58', 'lab/tests/test_cii_r36_retained_monitor.py': '435d6894c2247f7956403b4b106ef1f48118aaca66d26607d64aa0e81e787641'}
R36_MONITOR_METHODS = {'FooterTests': ('test_all_original_shortcuts_wrap_without_clipping', 'test_follow_footer_persists_in_every_tab_and_search', 'test_help_uses_the_same_control_inventory'), 'ModelTests': ('test_cursor_prefix_replacement', 'test_cursor_suffix_and_no_duplicates', 'test_cursor_truncation', 'test_missing_finish', 'test_raw_tamper', 'test_reject_component_seal', 'test_reject_confirmed_rf_claim', 'test_reject_operational_claim', 'test_reject_symlink', 'test_reject_wrong_bundle', 'test_reopen_byte_exact_without_query'), 'MonitorTests': ('test_cli_routes_original_tui', 'test_incremental_native_events', 'test_native_report_reopened_and_projected', 'test_original_tui_events_report_and_exit', 'test_pending_and_no_authority', 'test_report_failure_does_not_promote', 'test_report_pin_pair_required', 'test_snapshot_is_copy', 'test_stale_is_not_current', 'test_truncated_history_hides_unverified_events', 'test_worker_does_not_block_snapshot')}


# 0087-C: real signing producer; tests with disposable encrypted keys.
CP36_ISSUER_SHA256 = {'src/ardrec/coordination/cp36_scope_issuer.py': 'feb5d91edd9b220c72592e7d3c288b6dc0fa5d4b6ff4b991ee7c4cc74a58cd3f', 'lab/tests/test_cii_cp36_scope_issuer.py': '935b9523b34365a1b219a9edd681447babde1d6fa82988219c78343a04471be4', 'docs/development/cp36-scope-issuer.md': '951fae14c074ee0e3c64b8f46e056c1e722dd77e36ee42ce36eea8ae60a5db9c'}
CP36_ISSUER_METHODS = ('test_all_three_native_case_bindings', 'test_clock_rollback_refused', 'test_closed_signer_refused', 'test_expired_scope_cannot_renew', 'test_no_reissue', 'test_old_external_head_rejected', 'test_renewal_is_native_chain_extension', 'test_signature_role_rejected', 'test_stale_current_is_refused', 'test_tampered_snapshot_rejected', 'test_terminal_revocation', 'test_wrong_case_rejected', 'test_wrong_passphrase')


def verify_cp36_issuer(root):
    import ast
    for path, expected in CP36_ISSUER_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected, 'Fuente emisor CP36 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_cp36_scope_issuer.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'ScopeIssuerTests']
    require(len(classes) == 1, 'Clase emisor CP36 alterada')
    actual = tuple(sorted(n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')))
    require(actual == CP36_ISSUER_METHODS, 'Inventario emisor CP36 alterado')
    return len(actual)


# 0087-D: retained postreceipt, no physical admission.
CP36_POSTRECEIPT_SHA256 = {'src/ardrec/coordination/cp36_postreceipt.py': '73342f9dfa8824add77edb4b7afc456648b934cde0d5948d8281bf20971f79a1', 'lab/tests/test_cii_cp36_postreceipt.py': 'a71372e172d5789e168c2c86ab58383fcdb87d035fac5d1b54d64c6d3c47ff29', 'docs/development/cp36-postreceipt.md': 'f0df650fd0933a6bd21a1dd073c53fda983c18bd2f7193280d9a8b1baf860149'}
CP36_POSTRECEIPT_METHODS = {'AgendaTests': ('test_cli_route', 'test_duplicate_refused_even_no_start', 'test_empty', 'test_future_generation_refused', 'test_out_of_order_refused', 'test_pending_overlap_refused', 'test_plan_rejects_path_override', 'test_promotion_refused', 'test_sequential_native_agenda', 'test_tamper_refused'), 'CoordinatorTests': ('test_complete_reopen_never_calls_writer', 'test_native_failure_propagates_without_retry', 'test_one_native_writer', 'test_partial_never_retry_or_reopen', 'test_symlink_destination_refused'), 'NativeIntegrationTests': ('test_direct_publish_and_reopen', 'test_no_start_consumes_agenda_slot_not_execution', 'test_reconciled_publish_and_reopen', 'test_wrong_protocol_never_publishes'), 'HandoffModelTests': ('test_handoff_binds_native_publication', 'test_tampered_lineage_rejected_after_writer', 'test_wrong_native_successor_rejected', 'test_wrong_review_blocks_writer')}


def verify_cp36_postreceipt(root):
    import ast
    for path, expected in CP36_POSTRECEIPT_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected, 'Fuente postreceipt CP36 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_cp36_postreceipt.py').read_bytes())
    actual = {c.name: tuple(sorted(n.name for n in c.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')))
              for c in tree.body if isinstance(c, ast.ClassDef)}
    require(actual == CP36_POSTRECEIPT_METHODS, 'Inventario postreceipt CP36 alterado')
    return sum(map(len, actual.values()))


# Offline successor presentation, not native rebinding.
CP36_SUCCESSOR_VIEW_SHA256 = {'src/ardrec/coordination/cp36_successor_view.py': '2c1dac23d6dc0a1e436087338f68e13044eb6b8551c1e4c540d05e0951f81386', 'lab/tests/test_cii_cp36_successor_view.py': '5b604d70f6d89cdc2dd47bba240c4cef8fa2f9119fdd04a519e9c6c91efdb55c', 'docs/development/cp36-successor-view.md': 'a9b9655d4ef3b79a65c003e54e131ea795e3bea007212e39a15cb5ebf84c27d4'}
CP36_SUCCESSOR_VIEW_METHODS = ('test_cli_route', 'test_cross_case', 'test_monitor_reads_successor_not_historical', 'test_native_promotion_refused', 'test_nic_rejected_even_with_new_pin', 'test_old_uuid', 'test_projection_is_not_authority', 'test_report_boundary', 'test_report_pin', 'test_xml_drift')

def verify_cp36_successor_view(root):
    import ast
    for path, expected in CP36_SUCCESSOR_VIEW_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected, 'Fuente sucesor CP36 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_cp36_successor_view.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'SuccessorViewTests']
    require(len(classes) == 1, 'Clase sucesor CP36 alterada')
    actual = tuple(sorted(n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')))
    require(actual == CP36_SUCCESSOR_VIEW_METHODS, 'Inventario sucesor CP36 alterado')
    return len(actual)


def verify_r36_monitor(root):
    import ast
    for path, expected in R36_MONITOR_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente seguimiento R36 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_r36_retained_monitor.py').read_bytes())
    actual = {n.name: tuple(sorted(x.name for x in n.body if isinstance(x, ast.FunctionDef) and x.name.startswith('test_')))
              for n in tree.body if isinstance(n, ast.ClassDef)}
    require(actual == R36_MONITOR_METHODS, 'Inventario seguimiento R36 alterado')
    return sum(map(len, actual.values()))


# D05-C2: native A1/A2 single-attempt candidate, not operational.
D05C2_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_successor_preview.py': '3cdb05cfa094a7a8889e984bb52d3161a8f2bc44a46fc4a7af1916a745047d09', 'lab/tests/test_cii_d05c_successor_preview.py': 'bf292db7e28a4fe27780cbdaece246abdb8ed71634e3b638ba15cf25212783d1'}
D05C2_METHODS = frozenset(('test_boundary_and_determinism', 'test_cross_view_rejected', 'test_input_immutable_and_ratings_retained', 'test_native_source_chain', 'test_single_attempt_exact', 'test_source_drift_rejected'))


def verify_d05c2(root):
    import ast
    for path, expected in D05C2_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C2 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_successor_preview.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CSuccessorPreviewTests']
    require(len(classes) == 1, 'Clase D05-C2 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == 6 and set(names) == D05C2_METHODS, 'Inventario D05-C2 alterado')
    return len(names)


# D05-C4: identity and exact correspondence of reviewed inputs only.
D05C4_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_review_binding.py': '75fbcaa66dcece1b2635536790c256576f1754b15556bc2aea73560cd16dd867', 'lab/tests/test_cii_d05c_review_binding.py': '90d8947aadc18492fc8c39bca537351df2564073124bf509b2b3afd56deba0d6'}
D05C4_METHODS = frozenset(('test_candidate_drift', 'test_cross_cut', 'test_exact_binding', 'test_no_authority', 'test_receipt_drift', 'test_review_pin', 'test_support_drift'))


def verify_d05c4(root):
    import ast
    for path, expected in D05C4_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C4 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_review_binding.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CReviewBindingTests']
    require(len(classes) == 1, 'Clase D05-C4 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == 7 and set(names) == D05C4_METHODS, 'Inventario D05-C4 alterado')
    return len(names)


# D05-C5: retained typed successor, no operational grant.
D05C5_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_typed_successor.py': '7e9dcd45380d6981f18b0026252f8b71747be32e5fff439738eed31c11d46ce9', 'lab/tests/test_cii_d05c_typed_successor.py': 'c97568bbb5637edbcf0a0bbf1735993c901ceedc5862d6b24f78609c21272a76', 'crates/ardrec-executor/examples/d05c_typed_preparation.rs': 'b381514ed6344f4f09579cf3e0c68c68141735bd2ac6a927d7ffbb90d7b4a8d9'}
D05C5_METHODS = frozenset(('test_cross_context_rejected', 'test_drift_rejected', 'test_native_successor', 'test_object_tamper_rejected', 'test_promotion_rejected', 'test_slot_relation', 'test_unknown_intent_rejected'))


def verify_d05c5(root):
    import ast
    for path, expected in D05C5_SOURCE_SHA256.items():
        if path == 'crates/ardrec-executor/examples/d05c_typed_preparation.rs':
            require(expected == 'b381514ed6344f4f09579cf3e0c68c68141735bd2ac6a927d7ffbb90d7b4a8d9',
                    'Huella historica D05-C5 alterada: ' + path)
            # CII-DEV-0086-R02: rustfmt 1.98.1, reviewed formatting-only successor.
            expected = '7d3d46d3ab0c47de43a86b95de04125e3d6491504e278bc0727fc37d0bcaa539'
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C5 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_typed_successor.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CTypedSuccessorTests']
    require(len(classes) == 1, 'Clase D05-C5 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == len(D05C5_METHODS) and set(names) == D05C5_METHODS, 'Inventario D05-C5 alterado')
    return len(names)


# D05-C7: signed documentary scope review, no execution grant.
D05C7_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_scope_contract.py': '6d69980292beccc655d8b484b55d9e8e408e7af262034067e88500a2cf7753f7', 'lab/tests/test_cii_d05c_scope_contract.py': 'a6c9e2726dffb9f8cfb38f8ee52d95ed4c6afc2dff876f72c4a4419a298a7452'}
D05C7_METHODS = frozenset(('test_cross_case', 'test_expired', 'test_material_crossing', 'test_missing_input', 'test_native_contract', 'test_predecessor_drift', 'test_revoked', 'test_same_role', 'test_scope_expansion', 'test_signature_tamper', 'test_stale_revocation', 'test_valid_documentary_signatures'))


def verify_d05c7(root):
    import ast
    for path, expected in D05C7_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C7 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_scope_contract.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CScopeContractTests']
    require(len(classes) == 1, 'Clase D05-C7 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == len(D05C7_METHODS) and set(names) == D05C7_METHODS, 'Inventario D05-C7 alterado')
    return len(names)


# D05-C8: local read-only inventory and differentiated R36.2 panels.
D05C8_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_host_observation.py': 'cfa70586abd4e74a5526657a40db53ba43d7a74487f983c30974d3f04f5e2331', 'lab/tests/test_cii_d05c_host_observation.py': '0d843cd279f370e898d10e6c8368fe6740957c4fda518b2b2cdceefc1da2376e'}
D05C8_METHODS = frozenset(('test_distinct_panels', 'test_empty_distinct_from_unknown', 'test_malformed_rejected', 'test_parse_exact_names', 'test_poll_rate', 'test_readonly_command', 'test_root_no_command', 'test_unavailable_is_unknown'))


def verify_d05c8(root):
    import ast
    for path, expected in D05C8_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C8 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_host_observation.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CHostObservationTests']
    require(len(classes) == 1, 'Clase D05-C8 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == len(D05C8_METHODS) and set(names) == D05C8_METHODS, 'Inventario D05-C8 alterado')
    return len(names)


# D05-C9: retained native A3/A4/A5 refusal chain.
D05C9_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_native_gate.py': '654af1f83c439e9497e605b4027bbfb2ea7a398f4047d0d8aa66d3f60ca4de0f', 'lab/tests/test_cii_d05c_native_gate.py': 'be065f239bf0030caabb7102438d7c9fa08fdca5993440a139fb93f21df7c652'}
D05C9_METHODS = frozenset(('test_contract_pin', 'test_native_chain', 'test_no_grant_promotion', 'test_no_priority_invented', 'test_state_drift', 'test_unexpected_acceptance', 'test_view_pin', 'test_wrong_native_refusal'))


def verify_d05c9(root):
    import ast
    for path, expected in D05C9_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C9 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_native_gate.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CNativeGateTests']
    require(len(classes) == 1, 'Clase D05-C9 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == len(D05C9_METHODS) and set(names) == D05C9_METHODS, 'Inventario D05-C9 alterado')
    return len(names)


# D05-C10: versioned scope policy, no operational authority.
D05C10_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_runtime_policy.py': '4a3509823865d01fc19ffbe7ef2713a92797c81d956563b00c40d6e53c950403', 'lab/tests/test_cii_d05c_runtime_policy.py': 'bd2e31dbf04226d24c58d35475290c9f2b616c3e1dd378710380649c62b2d5d1'}
D05C10_METHODS = frozenset(('test_authority_promotion', 'test_cross_case', 'test_explicit_policy_review', 'test_material_drift', 'test_policy_bound', 'test_positive_conformance_not_authority', 'test_retry_rejected', 'test_review_not_implied', 'test_scope_expansion', 'test_source_drift', 'test_unknown_ledger'))


def verify_d05c10(root):
    import ast
    for path, expected in D05C10_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C10 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_runtime_policy.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CRuntimePolicyTests']
    require(len(classes) == 1, 'Clase D05-C10 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == len(D05C10_METHODS) and set(names) == D05C10_METHODS, 'Inventario D05-C10 alterado')
    return len(names)


# D05-C12: signed revocation chain, no operational authority.
D05C12_SOURCE_SHA256 = {'src/ardrec/coordination/d05c_revocation_chain.py': '61d6019df2a8579b30628b7f654986958aae322b84986193d7d034a2c9ad5831', 'lab/tests/test_cii_d05c_revocation_chain.py': 'b626c4d0b56c625fe5327725a37914028e9e55479723cdad40c0c9719f81a05f'}
D05C12_METHODS = frozenset(('test_cross_scope_historical', 'test_duplicate', 'test_first_entry', 'test_invalid_historical_signature', 'test_prefix_not_extended', 'test_strict_extension', 'test_terminal', 'test_time_rollback', 'test_wrong_head', 'test_wrong_prefix'))


def verify_d05c12(root):
    import ast
    for path, expected in D05C12_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == expected,
                'Fuente D05-C12 alterada: ' + path)
    tree = ast.parse(relative(root, 'lab/tests/test_cii_d05c_revocation_chain.py').read_bytes())
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'D05CRevocationChainTests']
    require(len(classes) == 1, 'Clase D05-C12 alterada')
    names = [n.name for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(names) == len(D05C12_METHODS) and set(names) == D05C12_METHODS, 'Inventario D05-C12 alterado')
    return len(names)


def verify_physical_dev_b04(root):
    import ast

    for path, digest in PHYSICAL_DEV_B04_SOURCE_SHA256.items():
        raw = relative(root, path).read_bytes()

        require(
            hashlib.sha256(raw).hexdigest() == digest,
            'Fuente DEV B04 modificada: ' + path,
        )

    path = relative(
        root,
        'lab/tests/test_cii_physical_dev_characterization.py',
    )

    parsed = ast.parse(path.read_bytes())

    classes = [
        node for node in parsed.body
        if isinstance(node, ast.ClassDef)
    ]

    require(
        len(classes) == 1
        and classes[0].name == 'PhysicalDevCharacterizationTests',
        'Clase de pruebas DEV B04 alterada',
    )

    methods = [
        node.name
        for node in classes[0].body
        if isinstance(node, ast.FunctionDef)
        and node.name.startswith('test_')
    ]

    require(
        len(methods) == 7
        and set(methods) == PHYSICAL_DEV_B04_METHODS,
        'Inventario DEV B04 alterado',
    )

    return len(methods)


def reviewed_source_digest(path, historical_digest):
    # AL-06-0068-R1: exact reviewed successors; preserve the R26 historical registry.
    if path == 'src/ardrec/reconciliation.py':
        require(historical_digest == '96fdbc0fdba60dbab9c3089444f2e3e119aa93a561562839aa7ee13583a9bcf0', "Huella historica AL-06-0068 alterada: " + path)
        return '286ded614c23d2e137a42e3dab2914d16096770901e53a5dd1bdbe35b0327b8c'
    if path == 'tests/unit/test_reconciliation.py':
        require(historical_digest == 'feafacbaa0bd9a2647fbbf7845cb5e3b25174289acebacefb8b972671de61ca2', "Huella historica AL-06-0068 alterada: " + path)
        return 'b91abee9232243b5e4af4824d1f94119b0438b4148870654ad87f779c23efb2c'
    if path == 'crates/ardrec-executor/src/reconciliation_transport.rs':
        require(historical_digest == AL07_RUST_TRANSPORT_BASE_SHA256, 'Huella historica Rust AL-07 alterada')
        return AL07_SOURCE_SHA256[path]
    if path == "src/ardrec/reconciliation_transport.py":
        require(historical_digest == AL07_TRANSPORT_BASE_SHA256, "Huella historica AL-07 alterada")
        return AL07_SOURCE_SHA256[path]
    if path == 'src/ardrec/coordination/native_analytical_contract.py':
        require(historical_digest == AL06_SOURCE_SHA256[path],
                'Huella histórica AL-06 previa a DEV-08 alterada')
        return AL06_0073_CURRENT_SHA256[path]
    if path == E3_7_NATIVE_PATH:
        require(historical_digest == E3_7_NATIVE_BASE_SHA256,
                "Huella histórica E3.7 alterada")
        return AL06_0087_CURRENT_SHA256[path]
    if path == R306_JOURNAL_PATH:
        require(historical_digest == R306_JOURNAL_BASE_SHA256,
                'Fuente R294 modificada: huella histórica R306 alterada')
        return R306_JOURNAL_CURRENT_SHA256
    if path == R287_ARCHIVE_PATH:
        require(historical_digest == R287_ARCHIVE_BASE_SHA256,
                "Huella histórica R287 alterada")
        require(R287_ARCHIVE_CURRENT_SHA256 == AL06_0085_CURRENT_SHA256[R287_ARCHIVE_PATH],
                "Huella vigente R287 inconsistente con AL-06-0085")
        return R287_ARCHIVE_CURRENT_SHA256
    return historical_digest


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(root, name):
    return json.loads((root / name).read_text(encoding='utf-8'))


def indexed(items):
    require(isinstance(items, list), 'Se requiere una lista')
    ids = [x['id'] for x in items]
    require(len(ids) == len(set(ids)), 'Identificador duplicado')
    return {x['id']: x for x in items}


def relative(root, name):
    require(isinstance(name, str) and bool(name), 'Ruta vacía')
    p = PurePosixPath(name)
    require(not p.is_absolute() and '..' not in p.parts and '\\' not in name,
            'Ruta externa: ' + name)
    target = root / name
    require(target.resolve().is_relative_to(root.resolve()) and target.is_file()
            and not any(x.is_symlink() for x in [target, *target.parents]), 'Ruta no regular: ' + name)
    return target


def bilingual(value):
    require(isinstance(value, dict) and set(value) == {'es', 'en'}
            and all(isinstance(v, str) and v.strip() for v in value.values()), 'Texto bilingüe incompleto')


def discover(root):
    """Discover real methods, including dynamically installed tests; never run them."""
    saved = sys.path[:]
    try:
        sys.path.insert(0, str(root / 'src'))
        sys.path.insert(0, str(root / 'tests/unit'))
        loader = unittest.TestLoader()
        suite = loader.discover(str(root / 'tests/unit'), pattern='test_*.py')
        require(not loader.errors, 'Error al descubrir pruebas: ' + str(loader.errors))
        def flatten(items):
            for item in items:
                if isinstance(item, unittest.TestSuite):
                    yield from flatten(item)
                else:
                    yield item.id()
        ids = list(flatten(suite))
        require(len(ids) == len(set(ids)), 'Identidades de pruebas duplicadas')
        return sorted(ids)
    finally:
        sys.path[:] = saved


def render(registry):
    lines = ['# Trazabilidad vigente / Current traceability', '',
             '## Español', '',
             'Base revisada: `' + registry['baseline_commit'] + '`. Fuente: `' + SOURCE + '`.', '',
             registry['scope']['es'], '',
             '**Lectura:** requisito → algoritmo o responsable → componente → módulo y comprobaciones → evidencia → trabajo pendiente.', '',
             'Una asociación a una suite identifica soporte parcial del componente; no afirma que cada método pruebe todo el requisito. Los 405 métodos Python incluyen métodos generados dinámicamente. Los 73 métodos Rust y los siete verificadores tienen identidades separadas. La evidencia recibida se atribuye a las suites de la base, no a esta nueva versión ni a resultados individuales.', '',
             'Los planes TF/TE/TM conservan estado pendiente. Los 51 casos son oráculos de referencia; no son ejecuciones de A1–A10. AL-06 y AL-07 y las siete obligaciones residuales conservan sus condiciones de entrada.', '',
             '## English', '', registry['scope']['en'], '',
             'Read requirement → algorithm or owner → component → modules/checks → evidence → pending work. Component-suite links indicate partial support, not assertion-level or full-requirement coverage. Baseline suite evidence does not establish execution of this new version or individual tests. Verification plans and full acceptance remain pending; 51 reference oracles are not A1–A10 executions.', '',
             '## Requisitos / Requirements', '',
             '| ID | Fuente / Source | Algoritmos / Algorithms | Componentes / Components | Pasos / Steps | Verificación prevista / Planned verification |',
             '| --- | --- | --- | --- | --- | --- |']
    for row in registry['requirements']:
        alg = ', '.join(row['algorithms']) or 'Responsable metodológico / Methodological owner'
        lines.append('| ' + ' | '.join([row['id'], ', '.join(row['source_sections']), alg,
                    ', '.join(row['components']) or 'Pendiente / Pending',
                    ', '.join(map(str, row['roadmap_steps'])), row['planned_verification']['id']]) + ' |')
    for row in registry['requirements']:
        lines += ['', '### ' + row['id'], '', row['requirement']['es'], '', row['requirement']['en'], '',
                  '- Pendiente: ' + row['remaining_work']['es'],
                  '- Pending: ' + row['remaining_work']['en'],
                  '- Verificación prevista / Planned verification: `' + row['planned_verification']['id'] + '` — ' + row['planned_verification']['es'],
                  '- Planned check: ' + row['planned_verification']['en'],
                  '- Obligaciones / Obligations: ' + (', '.join(row['development_obligations']) or 'Plan específico del requisito / Requirement verification plan'),
                  '- Evidencia / Evidence: ' + ('EV-MAIN26-CI: suites de componentes / component suites' if row['components'] else 'Sin ejecución acreditada / No execution evidence')]
    lines += ['', '## Componentes y comprobaciones / Components and checks', '']
    for comp in registry['components']:
        lines += ['### ' + comp['id'], '', comp['scope']['es'], '', comp['scope']['en'], '',
                  '- Requisitos / Requirements: ' + ', '.join(comp['requirements']),
                  '- Módulos / Modules: ' + ', '.join('`' + x + '`' for x in comp['modules']),
                  '- Comprobaciones / Checks: ' + str(len(comp['checks'])) + '; identidades y comandos en `development-v2.json`.',
                  '- Evidencia de base / Baseline evidence: ' + ', '.join(comp['evidence_ids']), '']
    lines += ['## Mantenimiento / Maintenance', '',
              'Español: al cambiar un requisito o componente, actualizar sus vínculos, huellas, pruebas y evidencia en una revisión identificable. Registrar una comprobación pendiente cuando aún no exista. Conservar v1 y el cierre del punto 1. Ejecutar `python3 scripts/verificar_trazabilidad_actual.py` y la suite Python; CI repite la validación.', '',
              'English: when a requirement or component changes, update links, hashes, checks and evidence in an identifiable revision. Keep missing checks explicitly planned. Preserve v1 and point 1 closure. Run the current traceability checker and Python suite; CI repeats validation.', '']
    return '\n'.join(lines)



# P8-R53/R54: extensión explícita del inventario Rust.
# No modifica los 73 registros históricos de development-v2.json.
# Declarar una prueba aquí acredita su identidad, no su aceptación
# funcional, su ejecución en laboratorio ni autorización operacional.
P8_R53_R54_RUST_TESTS = {
    "crates/ardrec-executor/src/p8_resource_contract.rs": frozenset({
        "bounded_data_never_authorizes",
        "zero_limit_rejected",
        "unbounded_limit_rejected",
        "hidden_retries_rejected",
        "total_deadline_rejected",
        "stdout_and_stderr_limits_rejected",
        "aggregate_capture_limit_rejected",
        "capture_overflow_rejected",
        "transfer_and_entries_rejected",
        "excess_attempts_rejected",
        "all_existing_profile_ids_remain_denied",
    }),
    "crates/ardrec-executor/src/p8_bounded_capture.rs": frozenset({
        "valid_capture_never_authorizes",
        "invalid_zero_budget_is_rejected",
        "unbounded_storage_is_rejected",
        "capture_before_attempt_is_rejected",
        "repeated_attempt_is_rejected_atomically",
        "stdout_excess_preserves_previous_content",
        "stderr_excess_preserves_previous_content",
        "aggregate_capture_excess_is_atomic",
        "exact_capture_boundary_is_accepted",
        "transfer_and_entry_excesses_are_atomic",
        "clock_regression_and_timeout_are_rejected",
        "arithmetic_overflow_is_rejected",
        "all_29_profiles_remain_denied",
    }),
}


# P9-R11-R03: extension explicita para CUATRO pruebas de identidad del
# sondeo read-only de testigos. No altera inventarios historicos ni autoriza P8.
P9_R11_RUST_TESTS = {
    "crates/ardrec-executor/src/p9_r11_witness_probe.rs": frozenset({
        "parses_stat_with_inner_parentheses",
        "parses_uid_without_accepting_missing_data",
        "process_scheduler_state_transition_preserves_verified_identity",
        "changed_pid_parent_group_start_or_uid_still_rejected",
    }),
}


# R99: siete pruebas de transporte SSH loopback, sin autoridad P8.
# La línea base histórica de 73 pruebas sigue congelada.
R99_RUST_TESTS = {
    "crates/ardrec-executor/src/r99_ssh_loopback.rs": frozenset({
        "r99_valid_ssh_2_identification",
        "r99_valid_legacy_compatibility_identification",
        "r99_non_ssh_banner_rejected",
        "r99_nonprintable_banner_rejected",
        "r99_oversized_banner_rejected",
        "r99_eof_rejected",
        "r99_zero_port_never_connects",
    }),
}


# R105: diez pruebas SSHv2 loopback revisadas, sin despacho ni
# acreditacion de ejecucion contra invitado.
R105_RUST_TESTS = {
    "crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs": frozenset({
        "r105_real_local_handshake_and_kexinit",
        "r105_rejects_non_ssh",
        "r105_rejects_legacy_id",
        "r105_rejects_wrong_packet_type",
        "r105_rejects_wrong_alignment",
        "r105_rejects_invalid_padding",
        "r105_rejects_truncated_packet",
        "r105_rejects_oversized_packet_before_read",
        "r105_rejects_empty_required_algorithms",
        "r105_rejects_port_zero",
    }),
}


# AL-06-0023: exact software-only extension; keep historical R105 inventory.
AL06_RECEIPT_RUST_TESTS = {
    "crates/ardrec-executor/src/receipt_material.rs": frozenset({
        "known_reference",
        "empty_support_reference",
        "bounded_reference",
    }),
}


def verify_p8_rust_inventory(observed, checks):
    """Concilia línea base congelada y extensión revisada; fail-closed."""
    historical = {
        c["id"]: c["symbol"]
        for c in checks.values()
        if c["kind"] == "RUST_UNIT"
    }

    extension = {
        path + "::" + symbol: symbol
        for path, symbols in P8_R53_R54_RUST_TESTS.items()
        for symbol in symbols
    }

    r11_extension = {
        path + "::" + symbol: symbol
        for path, symbols in P9_R11_RUST_TESTS.items()
        for symbol in symbols
    }

    r99_extension = {
        path + "::" + symbol: symbol
        for path, symbols in R99_RUST_TESTS.items()
        for symbol in symbols
    }

    r105_extension = {
        path + "::" + symbol: symbol
        for path, symbols in R105_RUST_TESTS.items()
        for symbol in symbols
    }

    require(
        len(R99_RUST_TESTS) == 1
        and R99_RUST_TESTS.get(
            "crates/ardrec-executor/src/r99_ssh_loopback.rs"
        ) == frozenset({
            "r99_valid_ssh_2_identification",
            "r99_valid_legacy_compatibility_identification",
            "r99_non_ssh_banner_rejected",
            "r99_nonprintable_banner_rejected",
            "r99_oversized_banner_rejected",
            "r99_eof_rejected",
            "r99_zero_port_never_connects",
        })
        and len(r99_extension) == 7,
        "Extensión Rust R99 incompleta"
    )

    require(
        len(historical) == 73,
        "Inventario Rust histórico alterado"
    )
    require(
        len(P8_R53_R54_RUST_TESTS) == 2
        and len(P8_R53_R54_RUST_TESTS[
            "crates/ardrec-executor/src/p8_resource_contract.rs"
        ]) == 11
        and len(P8_R53_R54_RUST_TESTS[
            "crates/ardrec-executor/src/p8_bounded_capture.rs"
        ]) == 13
        and len(extension) == 24,
        "Extensión Rust R53/R54 incompleta"
    )

    require(
        not (set(historical) & set(extension)),
        "Colisión con inventario Rust histórico"
    )
    require(
        len(P9_R11_RUST_TESTS) == 1
        and P9_R11_RUST_TESTS.get(
            "crates/ardrec-executor/src/p9_r11_witness_probe.rs"
        ) == frozenset({
            "parses_stat_with_inner_parentheses",
            "parses_uid_without_accepting_missing_data",
            "process_scheduler_state_transition_preserves_verified_identity",
            "changed_pid_parent_group_start_or_uid_still_rejected",
        })
        and len(r11_extension) == 4,
        "Extensión Rust P9-R11 incompleta"
    )
    require(
        not ((set(historical) | set(extension)) & set(r11_extension)),
        "Colisión con inventario Rust P9-R11"
    )

    expected = dict(historical)
    expected.update(extension)
    require(len(expected) == 97, "Inventario Rust 73+24 alterado")
    expected.update(r11_extension)

    require(
        len(expected) == 101,
        "Inventario Rust previo alterado"
    )
    require(
        not (set(expected) & set(r99_extension)),
        "Colisión con inventario Rust previo R99"
    )

    expected.update(r99_extension)
    require(len(expected) == 108, "Inventario Rust previo R105 alterado")

    require(
        len(R105_RUST_TESTS) == 1
        and R105_RUST_TESTS.get("crates/ardrec-executor/src/r105_ssh_kexinit_loopback.rs")
            == frozenset({
                "r105_real_local_handshake_and_kexinit",
                "r105_rejects_non_ssh",
                "r105_rejects_legacy_id",
                "r105_rejects_wrong_packet_type",
                "r105_rejects_wrong_alignment",
                "r105_rejects_invalid_padding",
                "r105_rejects_truncated_packet",
                "r105_rejects_oversized_packet_before_read",
                "r105_rejects_empty_required_algorithms",
                "r105_rejects_port_zero",
            })
        and len(r105_extension) == 10
        and not (set(expected) & set(r105_extension)),
        "Extension Rust R105 incompleta o con colisiones"
    )
    expected.update(r105_extension)
    require(len(expected) == 118, "Inventario Rust previo AL-06 alterado")

    receipt_extension = {
        path + "::" + symbol: symbol
        for path, symbols in AL06_RECEIPT_RUST_TESTS.items()
        for symbol in symbols
    }
    require(
        len(AL06_RECEIPT_RUST_TESTS) == 1
        and AL06_RECEIPT_RUST_TESTS.get(
            "crates/ardrec-executor/src/receipt_material.rs"
        ) == frozenset({"known_reference", "empty_support_reference", "bounded_reference"})
        and len(receipt_extension) == 3
        and not (set(expected) & set(receipt_extension)),
        "Extension Rust AL-06-0023 incompleta o con colisiones"
    )
    expected.update(receipt_extension)
    require(len(expected) == 121, "Inventario Rust previo AL-06-0024 alterado")
    bound_names = frozenset(('bound_result_recovery_and_reconciliation', 'bound_result_rejects_wrong_effective_bytes', 'bound_result_rejects_wrong_or_duplicate_supports', 'bound_result_rejects_stream_mismatch_and_truncation', 'bound_result_legacy_path_remains_compatible'))
    bound_extension = {"crates/ardrec-executor/src/receipt_material.rs::" + name: name
                       for name in bound_names}
    require(len(bound_extension) == 5 and not (set(expected) & set(bound_extension)),
            "Extension Rust AL-06-0024 incompleta o con colisiones")
    expected.update(bound_extension)
    require(len(expected) == 126, "Inventario Rust previo AL-06-0025 alterado")
    persisted_names = frozenset(('persisted_result_retains_and_recovers_bytes', 'persisted_result_wrong_material_no_write', 'persisted_result_corrupt_object_blocks_journal', 'persisted_result_rejects_symlink_and_concurrent_root', 'persisted_result_journal_rejection_leaves_uncredited_objects'))
    persisted_extension = {"crates/ardrec-executor/src/receipt_material.rs::" + name: name
                           for name in persisted_names}
    require(len(persisted_extension) == 5 and not (set(expected) & set(persisted_extension)),
            "Extension Rust AL-06-0025 incompleta o con colisiones")
    expected.update(persisted_extension)
    require(len(expected) == 131, "Inventario Rust previo CII alterado")
    cii_extension = {CII_RUST_TEST_PATH + "::" + name: name
                     for name in CII_RUST_TEST_IDS}
    require(len(cii_extension) == 6 and not (set(expected) & set(cii_extension)),
            "Extension Rust CII incompleta o con colisiones")
    expected.update(cii_extension)
    require(
        len(expected) == 137
        and len(observed) == 137
        and observed == expected,
        "Inventario Rust incompleto"
    )

    return {
        "historical_rust_tests": 73,
        "p8_r53_r54_rust_tests": 24,
        "p9_r11_rust_tests": 4,
        "current_rust_lib_tests": 137,
        "cii_supervision_rust_tests": 6,
        "al06_persisted_material_rust_tests": 5,
        "al06_bound_journal_rust_tests": 5,
        "al06_receipt_rust_tests": 3,
        "r105_rust_tests": 10,
        "r99_rust_tests": 7,
        "historical_inventory_changed": False,
    }


def verify_al06_reviewed_sources(root):
    # AL-06-0073: cross-role semantic validation and generation lineage.
    require(
        AL06_SOURCE_SHA256['src/ardrec/coordination/native_analytical_contract.py']
        == 'f2bf75776592f39f7516d67b9f63d893a138cfe65a0f9c58e71e286e82a74085',
        'Huella histórica AL-06-0073 alterada',
    )
    for path, expected in (AL06_0073_CURRENT_SHA256 | AL06_0074_CURRENT_SHA256 | AL06_0075_CURRENT_SHA256 | AL06_0076_CURRENT_SHA256 | AL06_0077_CURRENT_SHA256 | AL06_0078_CURRENT_SHA256 | AL06_0079_CURRENT_SHA256 | AL06_0080_CURRENT_SHA256 | AL06_0081_CURRENT_SHA256 | AL06_0082_CURRENT_SHA256 | AL06_0083_CURRENT_SHA256 | AL06_0084_CURRENT_SHA256 | AL06_0085_CURRENT_SHA256 | AL06_0086_CURRENT_SHA256 | AL06_0087_CURRENT_SHA256 | AL06_0088_CURRENT_SHA256 | AL06_0089_CURRENT_SHA256 | AL06_0090_CURRENT_SHA256 | AL06_0091_CURRENT_SHA256 | AL06_0092_CURRENT_SHA256 | AL06_0093_CURRENT_SHA256 | AL06_0094_CURRENT_SHA256 | AL06_0095_CURRENT_SHA256 | AL06_0096_CURRENT_SHA256).items():
        require(
            hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, expected),
            'Fuente AL-06-0073 modificada: ' + path,
        )
    require(
        hashlib.sha256(relative(root, E3_7_NATIVE_PATH).read_bytes()).hexdigest()
        == cii_successor_digest(E3_7_NATIVE_PATH, AL06_0087_CURRENT_SHA256[E3_7_NATIVE_PATH]),
        'Fuente de persistencia AL-06-0073 modificada',
    )
    # AL-06-0072: bounded dimension batch and downstream view.
    al06_0072_previous = {'src/ardrec/coordination/native_admission.py': '4378c6678686ded12579e3b916da4174ca64c1b27ddd4c1322cd5bb8d7b4dc58', 'lab/tests/test_al06_read_lifecycle.py': 'f2267465a85bcccb8d1933efb2e5ca0d94086c1c12f84a4decdc0825203814ac'}
    al06_0072_current = {'src/ardrec/coordination/native_admission.py': '79e9367c0f4fc43b7a93d7b51b426ae1ad5bf3db4e5ecc1af9786d4886b0a029', 'lab/tests/test_al06_read_lifecycle.py': '53dfd3ff2d8e854d7d7114b6e386a377bfe6461d567eae5073427e4a15d1561e'}
    for path, digest in {'src/ardrec/coordination/native_admission.py': '79e9367c0f4fc43b7a93d7b51b426ae1ad5bf3db4e5ecc1af9786d4886b0a029', 'lab/tests/test_al06_read_lifecycle.py': '53dfd3ff2d8e854d7d7114b6e386a377bfe6461d567eae5073427e4a15d1561e', 'docs/AL-06-0072-dimension-batch-analytical-continuity.md': 'a20f7a57af819257f7d355d63ef0f9b3c677c61a88af088020258759234321ca'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, (AL06_0091_CURRENT_SHA256 | AL06_0092_CURRENT_SHA256 | AL06_0093_CURRENT_SHA256 | AL06_0094_CURRENT_SHA256 | AL06_0095_CURRENT_SHA256 | AL06_0096_CURRENT_SHA256).get(path, digest)),
                "Fuente AL-06-0072 modificada: " + path)
    # AL-06-0071: exact source-bound proposed dimension review.
    for path, digest in {'src/ardrec/coordination/native_admission.py': '4378c6678686ded12579e3b916da4174ca64c1b27ddd4c1322cd5bb8d7b4dc58', 'lab/tests/test_al06_read_lifecycle.py': 'f2267465a85bcccb8d1933efb2e5ca0d94086c1c12f84a4decdc0825203814ac', 'docs/AL-06-0071-source-bound-dimension-review.md': 'd0f1057974c11ebdba05366c8a3f4e53c84550b72872c43667fa7939a1e876d7'}.items():
        if path in al06_0072_current:
            require(digest == al06_0072_previous[path], 'Huella historica AL-06-0072 alterada: ' + path)
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, (AL06_0091_CURRENT_SHA256 | AL06_0092_CURRENT_SHA256 | AL06_0093_CURRENT_SHA256 | AL06_0094_CURRENT_SHA256 | AL06_0095_CURRENT_SHA256 | AL06_0096_CURRENT_SHA256).get(path, al06_0072_current.get(path, digest))),
                "Fuente AL-06-0071 modificada: " + path)
    # AL-06-0069: supervisor integration.
    for path, digest in {'src/ardrec/supervised_reconciliation.py': '824af7d2538c5e3f4aba1a4e52e8d2ef2a46e7eed78eafcc384b022ac682e007', 'lab/tests/test_al07_supervised_reconciliation.py': '6e4d5806dcea39ce3b696e93aeaec7c9a191d1644b9ddbe79b0742f9cfbb20ec', 'docs/AL-06-0069-a10-supervisor-integration.md': '18458ad750377d1476a841bc4d13909ea40d38e95f171b77ccf00c1f1105b1fd'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, digest),
                "Fuente AL-06-0069 modificada: " + path)
    # AL-06-0068: A10 durable budget advance.
    for path, digest in {'src/ardrec/reconciliation.py': '286ded614c23d2e137a42e3dab2914d16096770901e53a5dd1bdbe35b0327b8c', 'tests/unit/test_reconciliation.py': 'b91abee9232243b5e4af4824d1f94119b0438b4148870654ad87f779c23efb2c', 'docs/AL-06-0068-a10-budget-advance.md': '884c84237fa3a8ab141083dc3ed71e5db8ca45d1f36ca68682ed36c25c3ef29a'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
                "Fuente AL-06-0068 modificada: " + path)
    # AL-06-0062: exact bound native support rejection.
    for path, digest in {'src/ardrec/evidence/native_support_integrity.py': 'ee5e359850d98e3061c48a899cfe493ed990139f12729559b8e175b978c1cbaf', 'lab/tests/test_r361_native_support_integrity.py': '418072eac3ad49523b4edcee7ea1e271b7afce598f1faa13af4ec982243442ec', 'docs/AL-06-0062-native-support-rejection.md': '3c7fa906373d0bfe09c217644f5ef9dffcc20218bf5d3f7f98ae630e65a05d37'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, AL06_0079_CURRENT_SHA256.get(path, digest)),
                "Fuente AL-06-0062/0079 modificada: " + path)
    # AL-06-0059: declared evidence projection.
    for path, digest in {'src/ardrec/evidence/evidence_revision.py': 'df317874ce9d40881d31cd0e630dcbf67631b5c01c40ed306ce70207c8adb851', 'lab/tests/test_r279_evidence_revision.py': '415b1979d83aeeb02e2011e9735a08c0facb41a4a59c19204d73903ce6226163', 'docs/AL-06-0059-declared-evidence-projection.md': '671379e59df70a4b244b559e3d86fba9c5033c6769fa7297639e4d9cc2a07701'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
                "Fuente AL-06-0059 modificada: " + path)
    # AL-06-0058: explicit A4 projection.
    for path, digest in {'src/ardrec/selection/greedy_development.py': '2542d4f6b241fd3abb997343e79e8d2829855aa0e8399b739dba65a8aaeca25d', 'lab/tests/test_p14_r27_selection.py': 'f9edb763a96e4deec0944c49e9aded88f50466bafae2dbb4d41a98822cee3ef7', 'docs/AL-06-0058-explicit-selection-model.md': 'd143a51658e78b15a11770c46e3d69fb8e834e738f530a08dda9edfd14ad8639'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == AL06_0086_CURRENT_SHA256.get(path, digest),
                "Fuente AL-06-0058/0086 modificada: " + path)
    # AL-06-0054: exact reviewed numeric observability successor.
    for path, digest in {'src/ardrec/experiments/parameter_sensitivity.py': 'fa6f42a2e0111151902dcc066d69286e73a373a6327f379fd928eeb960b9b50c', 'src/ardrec/stopping/ordinary_closure.py': '0723c676d23c5206becf0652ea5a41d513afd7ce74e4f270f6d08f9de7cde486', 'lab/tests/test_r187_parameter_sensitivity.py': 'cd867030cbd342a08681db43b8a390f6b466aa0191bdd14a49509443e4857aad', 'lab/tests/test_r277_ordinary_closure.py': 'afc4590895633ce3d5677631e5a67989ab4d000ff0c0fb9daaff778d6b0644a9', 'docs/AL-06-0054-exact-observability.md': 'bf3e93923399ac6f701738534a2524ae781842357f0c4f9e4ae3a054a020dc6e'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == AL06_0077_CURRENT_SHA256.get(path, digest),
                "Fuente AL-06-0054 modificada: " + path)
    # AL-06-0053: exact reviewed A1 empty-table successor.
    for path, digest in {'src/ardrec/rules/kernel.py': 'faf5504c1487a3fd3189ac5136240add5763ee83d3f49ebf6d11c3940671ad64', 'lab/tests/test_p14_r61_a1_decision_contract.py': '13dca48a3907b7fa290cdd67ac184bf9b1629dccb4c88f9fd23a7e48779c1f0f', 'docs/AL-06-0053-empty-decision-table.md': '4cfc21200104e5a1adf384de06dc1cbc7208d4f83c525cef3a339343096db438'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
                "Fuente AL-06-0053 modificada: " + path)
    # A reviewed revision must be exact, not an exemption from hash checking.
    require(set(AL06_SOURCE_SHA256) & set(AL06_0030_CURRENT_SHA256)
            == set(AL06_0030_HISTORICAL_SHA256),
            'Inventario historico AL-06-0030 alterado')
    for path, historical in AL06_0030_HISTORICAL_SHA256.items():
        require(AL06_SOURCE_SHA256[path] == historical,
                'Huella historica AL-06-0030 alterada: ' + path)
    for path, historical in AL06_SOURCE_SHA256.items():
        digest = (AL06_0030_CURRENT_SHA256 | AL06_0073_CURRENT_SHA256 | AL06_0076_CURRENT_SHA256 | AL06_0081_CURRENT_SHA256 | AL06_0082_CURRENT_SHA256 | AL06_0083_CURRENT_SHA256 | AL06_0084_CURRENT_SHA256 | AL06_0085_CURRENT_SHA256 | AL06_0086_CURRENT_SHA256 | AL06_0087_CURRENT_SHA256 | AL06_0088_CURRENT_SHA256 | AL06_0089_CURRENT_SHA256 | AL06_0091_CURRENT_SHA256 | AL06_0092_CURRENT_SHA256 | AL06_0093_CURRENT_SHA256 | AL06_0094_CURRENT_SHA256 | AL06_0095_CURRENT_SHA256 | AL06_0096_CURRENT_SHA256).get(path, historical)
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, digest),
                'Fuente AL-06 modificada: ' + path)
    # AL-06-0071: retain exact AL-06-0030 historical pins.
    al06_0071_historical = {'src/ardrec/coordination/native_admission.py': '8ff950ff4bb29af1545835589a0fe57498cefca4c86836d23c487721689dd87b', 'lab/tests/test_al06_read_lifecycle.py': '98730f5a419b9e429003b47b4628430523904d279d076bfd50dc824f4b4071d9'}
    al06_0071_current = {'src/ardrec/coordination/native_admission.py': '4378c6678686ded12579e3b916da4174ca64c1b27ddd4c1322cd5bb8d7b4dc58', 'lab/tests/test_al06_read_lifecycle.py': 'f2267465a85bcccb8d1933efb2e5ca0d94086c1c12f84a4decdc0825203814ac'}
    for path, digest in AL06_0030_CURRENT_SHA256.items():
        if path in al06_0071_current:
            require(path not in AL06_SOURCE_SHA256 and digest == al06_0071_historical[path], 'Huella historica AL-06-0071 alterada: ' + path)
        if path not in AL06_SOURCE_SHA256:
            if path in al06_0072_current:
                require(al06_0071_current[path] == al06_0072_previous[path], 'Huella historica AL-06-0072 alterada: ' + path)
            require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, (AL06_0091_CURRENT_SHA256 | AL06_0092_CURRENT_SHA256 | AL06_0093_CURRENT_SHA256 | AL06_0094_CURRENT_SHA256 | AL06_0095_CURRENT_SHA256 | AL06_0096_CURRENT_SHA256).get(path, al06_0072_current.get(path, al06_0071_current.get(path, digest)))),
                    'Fuente AL-06-0030 modificada: ' + path)

    # AL-06-0038: Rust-to-A10 vertical regression pins.
    require(hashlib.sha256(relative(root, 'docs/AL-06-0038-rust-native-query-vertical.md').read_bytes()).hexdigest() == '010d5905994bdec6444657d0c0dcbe3bf1de3982c41d9a4b0a3a57557ac6f7fe',
            'Fuente AL-06-0038 modificada: docs/AL-06-0038-rust-native-query-vertical.md')
    # AL-06-0038 prior vertical pin: 0f5b446e2dc71ce2b6721ba1e6ecc96338c5a007162b95439c491d677ae29032
    require(hashlib.sha256(relative(root, 'lab/tests/test_al06_material_vertical.py').read_bytes()).hexdigest() == '9b366b166e854a0b4f09dddad54f97e7c66a14b6d9196f0ed3bfe161c8929069',
            'Fuente AL-06-0038 modificada: lab/tests/test_al06_material_vertical.py')
    require(hashlib.sha256(relative(root, 'docs/AL-06-0040-cli-vertical-acceptance.md').read_bytes()).hexdigest() == '8a915b63a0d0e654ee5a6b0fd78317aed58f9efe9c0752cfde85e7026a8e4bef',
            'Fuente AL-06-0040 modificada: docs/AL-06-0040-cli-vertical-acceptance.md')
    # AL-06-0044: native mathematical hypothesis successors.
    al06_0044 = {'src/ardrec/coordination/native_dev_query.py': '26acd30b93ee2b7c12a397139c9e8219802e7f7b86b094d96e3b40969882e230', 'lab/tests/test_al06_native_query.py': 'a65afa9a0648fa42878228671c2260bf3fd64275eb1d00647ac9333a8ceef46b'}
    require(hashlib.sha256(relative(root, 'docs/AL-06-0044-native-hypothesis-query.md').read_bytes()).hexdigest() == '3e1710c26715827add0bbc7d235ed6390da9f4577d592769796ff5157bf8de2d',
            'Fuente AL-06-0044 modificada: docs/AL-06-0044-native-hypothesis-query.md')
    # AL-06-0043: native abstention review successors.
    al06_0043 = {'src/ardrec/coordination/native_dev_query.py': '05fa3afbcffdf67c60099a55f6803d7a3d325a272b5e9d5ad698b4780f5fdba6', 'lab/tests/test_al06_native_query.py': '5b0856687635a82842a0fc2b024c1ebcb77185864d6d4adf8b35bbd468a28d9a'}
    require(hashlib.sha256(relative(root, 'docs/AL-06-0043-native-decision-review.md').read_bytes()).hexdigest() == '497bb0d9834a14bf668ca7a562b96adff9203c3ebf95297a4c85c7229e1a84f0',
            'Fuente AL-06-0043 modificada: docs/AL-06-0043-native-decision-review.md')
    # AL-06-0041: exclusive staged A10 export successors.
    al06_0041 = {'src/ardrec/coordination/native_dev_query.py': '5258aa2db61b4e3a8bdf7f0e338ac4630ea32d0523ffeb1e58da672122a19ac4', 'lab/tests/test_al06_native_query.py': '4ee61b7f72771c6455ac8e3882392cc36ac252c430b545caed2aa5b7e01da9ee'}
    require(hashlib.sha256(relative(root, 'docs/AL-06-0041-export-recovery.md').read_bytes()).hexdigest() == 'ed6d8c5c2b12d80974adc708b2a39d8d2fc223698b8334ae6d72abae9553f165',
            'Fuente AL-06-0041 modificada: docs/AL-06-0041-export-recovery.md')
    # AL-06-0039: retained identity reconciliation successors.
    al06_0039 = {'src/ardrec/coordination/native_dev_query.py': '0c8daeebfae98000ad2a3c7cd34e04b6eaba2ff4a0ea13d05a99a3f3f239e3eb', 'lab/tests/test_al06_native_query.py': '389390bd6b6e080ecda67d1b5b81c603e738a217d1b1d0ef83663b9bef6313ff'}
    require(hashlib.sha256(relative(root, 'docs/AL-06-0039-retained-preparation-recovery.md').read_bytes()).hexdigest() == 'f8f16f85190c9aa0e1682d96fafb4f5fe37a6fbc9b55e2d55ca8d8ddd363dfeb',
            'Fuente AL-06-0039 modificada: docs/AL-06-0039-retained-preparation-recovery.md')
    # AL-06-0037: exact successors; historical pins below are retained.
    al06_0037 = {'src/ardrec/coordination/native_dev_query.py': '5b66992ab53e89ef4c5af0afc127a45c198b5acf5f1cb3319d79bea84c54abe0', 'lab/tests/test_al06_native_query.py': '620fa8d2d78cc87c167f6e534d7627b4c0995c01b002975b4910c679233aaea4', 'lab/tests/test_al06_dev_binding.py': '428c36030054dc42e197b396b1bcf9d6be582b9244f9ec985ec17a42488ebd1f', 'docs/AL-06-0037-dev-plan-consultation.md': '1d5cadbfef97e5a8cc7e9124a40503f1874cdaba4335faee936e28e9ab51cac7'}
    # AL-06-0032: explicit additional pins, historical revisions unchanged.
    # AL-06-0036: exact reviewed successors; retain AL-06-0032 pins above/below.
    al06_0036 = {'src/ardrec/coordination/native_dev_query.py': 'c602b51245da8f0af08b596c7a9f1f9de4d3605d3138445bdf538f001d3f99bb', 'lab/tests/test_al06_native_query.py': 'ca53461c6937f46f9519bb5cc4e4060a15d15323c1bf9bd9e36233a00b599191'}
    for path, digest in {'src/ardrec/__main__.py': '1e7b7efdc02bfdd5ff9d7a8ff89d31f6f775bac7383a60956f34c0302b977c65', 'src/ardrec/coordination/native_dev_query.py': '1bb2040c94a8cd81e831c7aa8a8d892dc26393df1396e25da9e7bd094a7103b8', 'lab/tests/test_al06_native_query.py': '864693df7b8f8887b4843856867edc0063c8949c9da5ff879686646e1fe5e549', 'docs/AL-06-0032-native-query.md': '3987942146ef2644f49182af9687addced38c28297d684c7cd9955bec2c259e5'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, (AL06_0075_CURRENT_SHA256 | AL06_0078_CURRENT_SHA256 | AL06_0080_CURRENT_SHA256 | AL06_0081_CURRENT_SHA256 | AL06_0082_CURRENT_SHA256 | AL06_0083_CURRENT_SHA256 | AL06_0084_CURRENT_SHA256 | AL06_0085_CURRENT_SHA256 | AL06_0086_CURRENT_SHA256 | AL06_0087_CURRENT_SHA256 | AL06_0088_CURRENT_SHA256 | AL06_0089_CURRENT_SHA256).get(path, al06_0044.get(path, al06_0043.get(path, al06_0041.get(path, al06_0039.get(path, al06_0037.get(path, al06_0036.get(path, digest)))))))),
                'Fuente AL-06-0032/0036 modificada: ' + path)
    require(hashlib.sha256(relative(root, 'docs/AL-06-0036-native-analysis-export.md').read_bytes()).hexdigest() == '971bdc7d095e2b04d15d7493bfdfa92a992a0443d455da37c3051e4e742bcbfa',
            'Fuente AL-06-0036 modificada: ' + 'docs/AL-06-0036-native-analysis-export.md')

    # AL-06-0048: exact binding successors; historical pins retained.
    al06_0048 = {'src/ardrec/coordination/native_dev_binding.py': '1b8c9bd2393079b6f7cdc36c50358ff684cb00ba8d7a203573554e40862fd977', 'lab/tests/test_al06_dev_binding.py': '3e7c7d65738cde9f4bd01a9193095d554cd7863facf7aa5ca037d1ad2ac2dea6', 'docs/AL-06-0048-native-catalog-continuity.md': '844754510a4df49c5a8a83e830032448685885cfe5e124cccb8702f10ff75647'}
    require(hashlib.sha256(relative(root, 'docs/AL-06-0048-native-catalog-continuity.md').read_bytes()).hexdigest() == al06_0048['docs/AL-06-0048-native-catalog-continuity.md'],
            "Fuente AL-06-0048 modificada")
    # AL-06-0047: exact binding successors.
    al06_0047 = {'src/ardrec/coordination/native_dev_binding.py': 'cb46380923ce7933a45fe1cd8106685b50c567244d0cbc9c1e2f4c6963be9c6b', 'lab/tests/test_al06_dev_binding.py': '68bbdc45e9723504a5ae4d4f0f2e8eacb0af8e2d3ac5a40cc78df21b1d2cc759', 'docs/AL-06-0047-native-pre-reservation-review.md': '5ee1a708a385f254db9263be03828137f103e6b878b2792bf674a885290ae5eb'}
    require(hashlib.sha256(relative(root, 'docs/AL-06-0047-native-pre-reservation-review.md').read_bytes()).hexdigest() == al06_0047['docs/AL-06-0047-native-pre-reservation-review.md'],
            "Fuente AL-06-0047 modificada")
    # AL-06-0034: new prospective binding sources only.
    for path, digest in {'src/ardrec/coordination/native_dev_binding.py': '53c460c6081a95d1e38a6912c979cee3b1016d8d59e69dd3f9dc146ef02096b5', 'lab/tests/test_al06_dev_binding.py': 'ff1d3473057de2e911adb11d162031477077fd8258867630d9a600f52779c301', 'docs/AL-06-0034-native-dev-binding.md': '8c50d6eb4ee943f98667ed49588de7980ff0151ecaaab8584be445aad7983342'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, al06_0048.get(path, al06_0047.get(path, al06_0037.get(path, digest)))),
                'Fuente AL-06-0034 modificada: ' + path)
    require(hashlib.sha256(relative(root, 'docs/AL-06-0037-dev-plan-consultation.md').read_bytes()).hexdigest() == al06_0037['docs/AL-06-0037-dev-plan-consultation.md'],
            'Fuente AL-06-0037 modificada: docs/AL-06-0037-dev-plan-consultation.md')

    # AL-06-0035: new headless backend revision, historical pins unchanged.
    for path, digest in {'src/ardrec/coordination/r391_dev_capture.py': '200f641fb495389c6ff5101f3e54557aaef2605acd667022defc7a9571f258d3', 'src/ardrec/coordination/r393_smb_successor.py': 'd44a0ede68f793d516f5f87a8ea596360f7728df899f3cbb49e43f086e796fd6', 'lab/tests/test_al06_headless_dev.py': '2bd0cfddea1a7ba587c05e2503e5369aa1dfc74e75dd42d555878a1826f37334', 'docs/AL-06-0035-headless-dev.md': '486ed37ab3551c5d9743f6fa265a247ad8f5d9bdcbfd3015fa814991f96e3947'}.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
                'Fuente AL-06-0035 modificada: ' + path)


def validate(root=ROOT, registry=None, evidence=None, *, discovered=None, check_note=True):
    registry = read(root, REGISTRY) if registry is None else registry
    evidence = read(root, EVIDENCE) if evidence is None else evidence
    old = read(root, 'docs/traceability/development-v1.json')
    closure = read(root, 'docs/traceability/point-1-closure-v1.json')
    coverage = indexed(read(root, 'docs/acceptance/current-coverage-v2.json')['criteria'])
    for doc in (registry, evidence):
        require(doc['schema_version'] == '2.0' and doc['baseline_commit'] == BASE, 'Base/version incorrecta')
        require(doc['source'] == {'label': 'TESIS ARDREC', 'sha256': SOURCE}, 'Fuente alterada')
    require(registry['status'] == 'REGISTERED_REQUIREMENTS_TRACED_NOT_SYSTEM_ACCEPTANCE', 'Alcance incorrecto')
    bilingual(registry['scope'])
    for key, expected in [('system_functional_acceptance', 'PENDING'), ('full_specification_alignment', 'PENDING'),
                          ('full_analytical_state', 'PENDING'), ('experimental_validation', 'NOT_RUN'),
                          ('algorithm_implementation', 'NOT_STARTED'), ('operational_prototype', 'NOT_STARTED'),
                          ('before_real_executor_gate', 'BLOCKED_BY_RESIDUAL_OBLIGATIONS')]:
        require(registry[key] == expected, 'Promoción sin evidencia: ' + key)
    require(registry['open_findings'] == closure['open_findings'] == ['AL-06', 'AL-07'], 'Hallazgos abiertos alterados')
    require(registry['scoped_closures'] == closure['scoped_closures'], 'Cierres acotados alterados')
    reqs = indexed(registry['requirements']); original = indexed(old['requirements'])
    require(set(reqs) == set(original) and len(reqs) == 44, 'Inventario de requisitos incompleto')
    components = indexed(registry['components']); checks = indexed(registry['test_inventory'])
    require({c['id']:c['requirements'] for c in components.values()} == COMPONENT_REQUIREMENTS, 'Asociación revisada de componentes alterada')
    ev = indexed(evidence['items'])
    require(set(ev) == {'EV-MAIN26-CI'}, 'Inventario de evidencia incorrecto')
    e = ev['EV-MAIN26-CI']
    require((e['kind'], e['commit'], e['run_id'], e['event'], e['branch'], e['workflow'], e['reported_conclusion']) ==
            ('USER_SUPPLIED_INTEGRATION_OUTPUT', BASE, 41358531943, 'push', 'main', '.github/workflows/ci.yml', 'success'), 'Identidad CI incorrecta')
    require(e['url'] == 'https://github.com/DrewSC13/ardrec/actions/runs/41358531943', 'URL CI incorrecta')
    require((e['python_tests'], e['rust_tests'], e['peer_scenarios']) == (405, 73, 7), 'Conteo CI incorrecto')
    require(e['reported_log_hashes'] == [
        {'job_id':125003719173,'sha256':'06c2e412f622652c71d3959d467eddd04254f31bd8e719010593f56f7dcdad07'},
        {'job_id':125003719260,'sha256':'985fdaeaee6bacbaa45fadc0b2be2508262202342a0361f8a8f990dd8446f0dd'}], 'Huellas recibidas alteradas')
    for key in ['independently_queried','per_test_results_available','raw_logs_archived_in_repository','proves_system_acceptance','proves_experimental_validation']:
        require(e[key] is False, 'Evidencia sobreatribuida: ' + key)
    bilingual(e['provenance'])
    require(evidence['new_increment_execution'] == 'PENDING_LOCAL_AND_REMOTE_VERIFICATION', 'Evidencia de esta revisión inventada')
    sources = registry['source_files']
    for path, digest in sources.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, reviewed_source_digest(path, digest)), 'Fuente modificada: ' + path)
    required_sources = {c['path'] for c in checks.values()} | {p for c in components.values() for p in c['modules']}
    required_sources |= {'docs/traceability/development-v1.json','docs/traceability/evidence-v1.json','docs/traceability/alignment-current-v1.json','docs/traceability/point-1-closure-v1.json','docs/acceptance/system-v1.json','docs/acceptance/current-coverage-v1.json','docs/acceptance/current-coverage-v2.json','tests/fixtures/model-reference-v1.json'}
    require(set(sources) == required_sources, 'Procedencia incompleta o ajena')
    observed = discover(root) if discovered is None else discovered
    r7_observed = sorted(
        x for x in observed if x.startswith(R7_TEST_MODULE + '.')
    )
    require(
        r7_observed == sorted(R7_TEST_IDS),
        'Metodos P8-R7 ausentes, nuevos o renombrados'
    )
    r8_observed = sorted(
        x for x in observed if x.startswith(R8_TEST_MODULE + '.')
    )
    require(r8_observed == sorted(R8_TEST_IDS),
            'Metodos P8-R8 ausentes, nuevos o renombrados')
    # R236 is an exact reviewed extension, not a wildcard exemption.
    r236_observed = sorted(
        x for x in observed
        if x.startswith(R236_TEST_MODULE + '.')
    )
    require(
        len(R236_TEST_IDS) == 12
        and r236_observed == sorted(R236_TEST_IDS),
        'Metodos R236 ausentes, nuevos o renombrados'
    )
    require(hashlib.sha256(relative(root, R287_TEST_PATH).read_bytes()).hexdigest()
            == R287_TEST_SHA256, "Fuente de pruebas R287 modificada")
    r287_observed = sorted(x for x in observed if x.startswith(R287_TEST_MODULE + '.'))
    require(len(R287_TEST_IDS) == 5 and r287_observed == sorted(R287_TEST_IDS),
            "Metodos R287 ausentes, nuevos o renombrados")
    for path, digest in R294_SOURCE_SHA256.items():
        require(
            hashlib.sha256(relative(root, path).read_bytes()).hexdigest()
            == reviewed_source_digest(path, digest),
            "Fuente R294 modificada: " + path,
        )
    r294_observed = sorted(
        x for x in observed if x.startswith(R294_TEST_MODULE + '.')
    )
    require(
        len(R294_TEST_IDS) == 13
        and r294_observed == sorted(R294_TEST_IDS),
        "Metodos R294 ausentes, nuevos o renombrados",
    )
    for path, digest in E3_7_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == digest,
                "Fuente E3.7 modificada: " + path)
    verify_al06_reviewed_sources(root)
    # AL-06-0069: exact successors, retain AL07 historical source map.
    al06_0069_historical = {'src/ardrec/supervised_reconciliation.py': 'ae103a86dd654b1081cc6e8b9d436d49b6ca6226a905cdd87574d89f44dcadc4', 'lab/tests/test_al07_supervised_reconciliation.py': '10200f21880fabf6ab22ca44434cb78aac68667e3cfdcf55c469289d7df5edb6'}
    al06_0069_current = {'src/ardrec/supervised_reconciliation.py': '824af7d2538c5e3f4aba1a4e52e8d2ef2a46e7eed78eafcc384b022ac682e007', 'lab/tests/test_al07_supervised_reconciliation.py': '6e4d5806dcea39ce3b696e93aeaec7c9a191d1644b9ddbe79b0742f9cfbb20ec'}
    for path, digest in AL07_SOURCE_SHA256.items():
        if path in al06_0069_current:
            require(digest == al06_0069_historical[path], "Huella historica AL-07 alterada: " + path)
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, al06_0069_current.get(path, digest)),
                "Fuente AL-07 modificada: " + path)
    for path, digest in AL04_SOURCE_SHA256.items():
        require(hashlib.sha256(relative(root, path).read_bytes()).hexdigest() == cii_successor_digest(path, digest),
                "Fuente AL-04 modificada: " + path)
    e37_observed = sorted(x for x in observed
                          if x.split(".")[0] in E3_7_TEST_MODULES)
    require(len(E3_7_TEST_IDS) == 66 and e37_observed == sorted(E3_7_TEST_IDS),
            "Metodos E3.7 ausentes, nuevos o renombrados")
    cii_observed = verify_cii_inventory(root, observed)
    physical_dev_b01_count = verify_physical_dev_b01(root)
    physical_dev_d02_count = verify_physical_dev_d02(root)
    physical_dev_b04_count = verify_physical_dev_b04(root)
    d05c_view_count = verify_d05c_view(root)
    r36_monitor_count = verify_r36_monitor(root)
    cp36_session_count = verify_cp36_session(root)
    prepared_genesis_count = verify_prepared_genesis(root)
    cp36_runtime_count = verify_cp36_runtime(root)
    cp36_issuer_count = verify_cp36_issuer(root)
    cp36_postreceipt_count = verify_cp36_postreceipt(root)
    cp36_successor_view_count = verify_cp36_successor_view(root)
    d05c2_count = verify_d05c2(root)
    d05c4_count = verify_d05c4(root)
    d05c5_count = verify_d05c5(root)
    d05c7_count = verify_d05c7(root)
    d05c8_count = verify_d05c8(root)
    d05c9_count = verify_d05c9(root)
    d05c10_count = verify_d05c10(root)
    d05c12_count = verify_d05c12(root)
    baseline = sorted(
        x for x in observed
        if x not in CII_PYTHON_IDS
        and x.split(".")[0] not in E3_7_TEST_MODULES
        and not x.startswith((TOOL_TEST + '.', R7_TEST_MODULE + '.',
                             R8_TEST_MODULE + '.', R236_TEST_MODULE + '.', R287_TEST_MODULE + '.', R294_TEST_MODULE + '.'))
    )
    declared = sorted(c['unittest_id'] for c in checks.values() if c['kind'] == 'PYTHON_UNIT')
    require(baseline == declared and len(baseline) == 405, 'Métodos Python ausentes, nuevos o renombrados')
    rust_observed = {}

    for path in (root / 'crates/ardrec-executor/src').rglob('*.rs'):
        for name in re.findall(
            '#\\[test\\]\\s*fn\\s+(\\w+)\\s*\\(',
            path.read_text(encoding='utf-8')
        ):
            test_id = path.relative_to(root).as_posix() + '::' + name
            require(
                test_id not in rust_observed,
                'Prueba Rust duplicada: ' + test_id
            )
            rust_observed[test_id] = name

    rust_inventory = verify_p8_rust_inventory(rust_observed, checks)
    require(sum(c['kind']=='INTEGRATION_SCRIPT' for c in checks.values())==7, 'Faltan verificadores de integración')
    require((registry['baseline_python_tests'],registry['baseline_rust_tests'],registry['integration_scripts'])==(405,73,7), 'Conteos de base alterados')
    for cid, c in components.items():
        bilingual(c['scope'])
        require(c['full_requirement_fulfillment'] is False and c['evidence_ids']==['EV-MAIN26-CI'], 'Componente sobreatribuido')
        require(c['verification_level']==('DOCUMENT_OR_REFERENCE_AUDIT_ONLY' if 'AUDIT' in cid else 'BASELINE_COMPONENT_SUITE_REPORTED'), 'Oráculo confundido con producción')
        require(c['checks'] and len(c['checks'])==len(set(c['checks'])) and all(t in checks for t in c['checks']), 'Vínculo de prueba roto')
        require(set(c['checks'])=={t['id'] for t in checks.values() if t['component']==cid}, 'Asignación de comprobaciones incoherente')
        require(c['requirements']==[r['id'] for r in reqs.values() if cid in r['components']] and c['requirements'], 'Índice de componente incoherente')
        for p in c['modules']:relative(root,p)
    for c in checks.values():
        require(c['component'] in components and c['fulfills_full_requirement'] is False
                and c['execution_attribution']=='BASELINE_SUITE_ONLY', 'Comprobación sobreatribuida')
        if c['kind']=='PYTHON_UNIT':
            mod,cls,method=c['unittest_id'].split('.')
            require(c['path']=='tests/unit/'+mod+'.py' and c['id']==c['path']+'::'+cls+'.'+method
                    and c['symbol']==cls+'.'+method, 'Identidad Python incoherente')
            require(c['command']==['python3','-m','unittest','discover','-s','tests/unit','-p',mod+'.py','-v'] and c['environment']=={'PYTHONPATH':'src'}, 'Comando Python incorrecto')
        elif c['kind']=='RUST_UNIT':
            require(c['id']==c['path']+'::'+c['symbol'] and c['command']==['cargo','test','--locked','--workspace','--lib'] and c['environment']=={}, 'Comando Rust incorrecto')
        else:
            require(c['kind']=='INTEGRATION_SCRIPT' and c['command']==['python3',c['path']] and c['environment']=={} and c['symbol'] is None, 'Comando integración incorrecto')
    obligations = indexed(registry['development_obligations'])
    originals = indexed(closure['development_obligations'])
    require(set(obligations)==set(originals) and len(obligations)==7, 'Obligaciones perdidas')
    for ident,o in obligations.items():
        require({k:v for k,v in o.items() if k!='requirements'}==originals[ident], 'Condición de entrada o residual alterada')
        require(o['requirements'] and len(o['requirements'])==len(set(o['requirements'])) and all(x in reqs for x in o['requirements']), 'Obligación sin seguimiento')
    for ident,r in reqs.items():
        base=original[ident]
        for key in ['kind','source_sections','requirement','algorithms','invariants','planned_modules','planned_verification','reference_cases','acceptance_status','system_functional_verification','experimental_validation']:
            require(r[key]==base[key], 'Requisito/aceptación histórica alterada: '+ident+'/'+key)
        require(r['test_links_inherited']==base['tests'], 'Enlaces históricos perdidos')
        require(all(t['test_id'] in checks for t in r['test_links_inherited']), 'Prueba heredada inexistente')
        require(r['open_findings']==[x for x in base['open_findings'] if x in registry['open_findings']], 'Hallazgo desligado de requisito')
        require(r['scoped_closed_findings']==[x for x in base['open_findings'] if x in registry['scoped_closures']], 'Cierre sin procedencia')
        require(r['components']==list(dict.fromkeys(r['components'])) and all(c in components for c in r['components']), 'Componente de requisito inválido')
        require(r['current_component_modules']==sorted({p for cid in r['components'] for p in components[cid]['modules']}), 'Módulos de requisito incoherentes')
        require(r['roadmap_steps'] and r['roadmap_steps']==sorted(set(r['roadmap_steps'])) and all(type(x) is int and 3<=x<=46 for x in r['roadmap_steps']), 'Plan de desarrollo inválido')
        require(r['development_obligations']==[o['id'] for o in obligations.values() if ident in o['requirements']], 'Obligación desvinculada')
        require(r['traceability_status']=='LINKED_WITH_EXPLICIT_PENDING_WORK', 'Estado de trazabilidad incorrecto')
        require(r['verification_relation']==('COMPONENT_SUITE_PARTIAL_SUPPORT' if r['components'] else 'PLANNED_ONLY_NO_EXECUTION_EVIDENCE'), 'Relación de verificación incorrecta')
        require(r['evidence_links']==([{'evidence_id':'EV-MAIN26-CI','claim':'COMPONENT_SUITES_ONLY_NOT_REQUIREMENT_ACCEPTANCE'}] if r['components'] else []), 'Evidencia incompatible con alcance')
        if ident.startswith('AC-'):
            require(r['implementation']==coverage[ident]['implementation'] and r['remaining_work']==coverage[ident]['remaining_work'], 'Cobertura del punto 1 alterada')
        else:
            require(not r['components'] and not r['algorithms'] and not r['test_links_inherited'] and r['non_algorithmic_owner']==base['non_algorithmic_owner']
                    and r['related_acceptance_criteria']==base['related_acceptance_criteria'] and r['implementation']=='NOT_ASSESSED' and r['remaining_work']==base['remaining_work'], 'Metodología presentada como ejecutada')
    for key in ['algorithms','invariants','reference_cases']:
        require(registry[key]==old[key], 'Algoritmos, invariantes u oráculos promovidos o modificados')
    expected={'modules':{p:[r['id'] for r in reqs.values() if p in r['current_component_modules']] for p in sorted({p for c in components.values() for p in c['modules']})},
              'checks':{t['id']:components[t['component']]['requirements'] for t in checks.values()},
              'evidence':{'EV-MAIN26-CI':[r['id'] for r in reqs.values() if r['components']]}}
    require(registry['reverse_indexes']==expected, 'Índices inversos incoherentes')
    workflow=(root/'.github/workflows/ci.yml').read_text()
    require(workflow.count('run: python3 scripts/verificar_trazabilidad_actual.py')==1, 'CI no ejecuta una sola validación vigente')
    if check_note:require((root/NOTE).read_text()==render(registry), 'Markdown desactualizado respecto de JSON')
    return {'requirements':44,'system_criteria':27,'methodological_obligations':17,'algorithms':10,'invariants':15,
            'reference_oracles':51,'components':len(components),'baseline_python_tests':405,'baseline_rust_tests':73,'integration_scripts':7,
            'e3_7_software_tests':len(e37_observed),
            'e3_7_reviewed_source_count':len(E3_7_SOURCE_SHA256)+1,
            'e3_7_hardware_freshness_accredited':False,
            'r294_journal_readback_tests':len(r294_observed),
            'r294_reviewed_source_count':len(R294_SOURCE_SHA256),
            'r287_archive_identity_tests':len(r287_observed),
            'r287_reviewed_archive_sha256':R287_ARCHIVE_CURRENT_SHA256,
            'cii_current_archive_sha256':cii_successor_digest(R287_ARCHIVE_PATH, R287_ARCHIVE_CURRENT_SHA256),
            'cii_reviewed_source_successors':len(CII_SOURCE_SUCCESSORS),
            'cii_python_methods':len(cii_observed),
            'physical_dev_d02_methods':physical_dev_d02_count,
            'physical_dev_b01_methods':physical_dev_b01_count,
            'physical_dev_b04_methods':physical_dev_b04_count,
            'd05c_prepared_view_methods':d05c_view_count,
            'r36_retained_monitor_methods':r36_monitor_count,
            'cp36_session_model_methods':cp36_session_count,
            'prepared_genesis_model_methods':prepared_genesis_count,
            'cp36_runtime_model_methods':cp36_runtime_count,
            'cp36_scope_issuer_model_methods':cp36_issuer_count,
            'cp36_postreceipt_model_methods':cp36_postreceipt_count,
            'cp36_successor_view_model_methods':cp36_successor_view_count,
            'd05c2_successor_preview_methods':d05c2_count,
            'd05c4_review_binding_methods':d05c4_count,
            'd05c5_typed_successor_methods':d05c5_count,
            'd05c7_scope_contract_methods':d05c7_count,
            'd05c8_host_observation_methods':d05c8_count,
            'd05c9_native_gate_methods':d05c9_count,
            'd05c10_runtime_policy_methods':d05c10_count,
            'd05c12_revocation_chain_methods':d05c12_count,
            'cii_rust_lib_methods':rust_inventory['cii_supervision_rust_tests'],
            'current_rust_lib_methods':rust_inventory['current_rust_lib_tests'],
            'development_obligations':7,'open_findings':['AL-06','AL-07'],'traceability':'PASS_REGISTERED_REQUIREMENTS',
            'system_functional_acceptance':'PENDING','experimental_validation':'NOT_RUN'}


if __name__=='__main__':
    try:
        result=validate()
        print(json.dumps(result,ensure_ascii=False,indent=2))
        print('ARDREC_CURRENT_TRACEABILITY=PASS')
    except (ValueError,KeyError,TypeError,OSError,SyntaxError) as error:
        print('ARDREC_CURRENT_TRACEABILITY=FAIL: '+str(error),file=sys.stderr)
        sys.exit(1)
