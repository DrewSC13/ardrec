# AL-06-0027 — Comparación semántica de material por familia / Family material comparison

## Alcance / Scope

The entry point `native_family_material.build` reads the original content-addressed
support bytes from the native receipt chain. It compares typed canonical fixture
values with independently pinned expected values, matching the request hash,
attempt, derived case, family, variant and required role. No inferred role from
an unstructured transcript; unknown material stays unresolved. Exact type and
value comparison distinguishes a Boolean from an integer. Duplicate or foreign
roles and changed pins fail closed. R361 reads and returns bytes from the same
validated file descriptor; existing callers keep the size-return contract.

The existing R58-H/I/J family kernels evaluate the explicit fixture assumptions,
not physical observations. Missing material/parameter pairs blocks completeness.
A mismatch is not an observed negative. The plan's preconditions, cleanup and
outcome are hypothetical, not measurements. Results are replayable; no mutation
of the analytical store, no dispatch, no confirmed Rf or physical freshness.
The 25 families / 29 variants are tested as software rules; the native receipt
fixture covers SSH-T01. Actual service-specific extractors and independent
physical evidence, calibration and freshness remain pending. AL04/06/07 OPEN;
P8 NO-GO. No new unit count is assigned to existing tests or subtests.

La interpretación se limita a un formato de prueba estructurado y acotado. No
se afirma que una etiqueta del plan o una coincidencia de bytes demuestre el
hecho técnico. A6 permanece ND y no se modifica A7/A8/A9 ni se acredita EXP.
