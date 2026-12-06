# AL-06-0080 — Native rule source binding / Enlace de fuentes de reglas nativas

## Contract / Contrato

The existing `consulta-nativa --ciclo-analitico` path evaluates A1 using
explicit reserved names in the frozen rule schema. No caller environment is
accepted. The journal, source documents, consumer and retained material must
first pass the existing native replay and external pin checks. Each bound field
records the service, rule source, consumer, context and analytical role pins.

La consulta existente obtiene los valores estructurales desde la reproducción
nativa y no desde afirmaciones del llamador. Los campos se vinculan únicamente
si están declarados en las tablas congeladas; los tipos son exactos.

| Field / Campo | Type / Tipo | Origin / Origen |
| --- | --- | --- |
| `ardrec_native_confirmed_phase` | TEXTO | Published projection |
| `ardrec_native_candidate_phase` | TEXTO | Current state |
| `ardrec_native_r0` | RACIONAL | Frozen characterization |
| `ardrec_native_cn` | RACIONAL | Frozen characterization |
| `ardrec_native_generation` | RACIONAL | Published generation |
| `ardrec_native_incorporated_starts` | RACIONAL | Service execution counters |
| `ardrec_native_no_pending_attempts` | LOGICO | Global pending attempt list |
| `ardrec_native_no_staged_change` | LOGICO | Global unpublished candidate flag |
| `ardrec_native_technical_truth` | LOGICO | ND; technical truth unaccredited |
| `ardrec_native_dispatch_allowed` | LOGICO | FALSO; DEV no-dispatch boundary |

The two global fields must not be interpreted as evidence of service safety,
complete coverage or convergence. Unknown nonreserved fields retain the
existing missing-field semantics. Unknown reserved names and incompatible
reserved types are rejected. R0 and CN are decoded through the native exact
projection codec. A configuration without reserved fields retains its prior
report shape. Existing retained inputs and stores are not rewritten.

## Boundaries / Limites

Logical rule selection, including a true ALLOW row, does not resolve a technical
control or authorize a new attempt, A9 publication, or risk confirmation.
The source seals establish consistency with the retained record, not physical
freshness or identity attestation. Positive technical admission remains pending;
DEV-08 and DEV-09 are not declared complete. P8 remains NO-GO.

## Verification / Verificacion

Seven new local fixture cases cover frozen-rule replay, pending reconciliation,
incorporated starts, reserved-field schema, crossed units, altered consumer and
unknown field behavior. The eleven previous retained-cycle cases are retained.
No physical operations are part of the test campaign.
