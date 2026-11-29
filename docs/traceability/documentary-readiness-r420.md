# R420 — Suficiencia documental / Documentary readiness

La consulta enlaza el material R410 sellado con la evaluación A1 existente (R412), valida el contrato de material mediante R414 sin revisiones y evalúa una guarda de suficiencia documental mediante el núcleo trivalente. La salida cuenta los ordinales ausentes sin inferir valores. No es el diagnóstico A3 completo, ni implementa A4. No genera una agenda, ni confiere autoridad, ni modifica sesiones o líneas base. Los ensayos sintéticos verifican contratos de software, no son observaciones científicas.

The read-only view binds sealed R410 material to R412 and checks R414's material contract with no reviews. It evaluates a documentary sufficiency predicate, not an operational A3 gate, and preserves unknown ordinals. No A4 selection, execution, evidence admission or publication is performed. Existing sessions remain unchanged.

`python -m ardrec suficiencia --material ABSOLUTE_PRIVATE_R410_CANDIDATE --manifest-sha256 EXPECTED_MANIFEST --transaction-sha256 EXPECTED_TRANSACTION`
