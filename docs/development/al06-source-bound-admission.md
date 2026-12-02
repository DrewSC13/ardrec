# AL-06-0020 — Decisión de admisión ligada a fuentes / Source-bound admission decision

## Español

`native_admission.build` reconstruye la revisión A6–A8 estricta y la procedencia
nativa. Comprueba el sello de E3, las identidades de registro, ejecución,
configuración, generación y snapshot, y la correspondencia uno a uno entre
revisiones documentales y recibos ligados. Conserva el hash de la fila completa
de procedencia y, para resultados conciliados, los hashes del resultado y de la
consulta por separado del reporte terminal. No lee herramientas ni inicia casos.

Cada condición obtiene una disposición explícita NO_ADMITIDO o INCONCLUSO y
una causa. No es una clasificación técnica válida: A6 técnico sigue ND. Las
disposiciones se proyectan al modelo matemático existente con dimensiones y
sustituciones ausentes; por tanto no producen un punto numérico. Las siete
referencias y la evaluación A8 se conservan. Un inventario vacío no implica
E=0. La publicación numérica se deniega. `publish_structural_result` exige
replay y pin de admisión antes de delegar al A9 estructural existente, que
revalida el candidato y las guardas bajo bloqueo. No cambia el evento histórico,
no incorpora la decisión de admisión como carga durable y no publica riesgo.

Pendiente: productor técnico por familia, acreditación de parámetros efectivos,
soportes y vigencia física, selección/sustitución técnica, y contrato versionado
para publicación numérica, objetivos, historia y convergencia. Sin despacho,
TPM, P8 GO ni unidades experimentales admitidas. Las pruebas son fixtures.

## English

The source-bound admission contract replays the strict native review and
provenance, binds documentary revisions to their native receipts (including
reconciled result and query digests), derives explicit non-admission reasons,
and passes unresolved conditions to the existing exact mathematical model.
No technical truth or numerical risk is promoted. A8 remains conservative.
The optional structural A9 wrapper reuses existing locked publication guards;
no historical event schema or durable analytical payload is migrated.
Physical admission and numerical A9 publication remain open. Tests are fixtures.
