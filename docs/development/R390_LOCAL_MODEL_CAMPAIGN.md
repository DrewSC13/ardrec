# R390 — Campaña analítica local integrada / Integrated local model campaign

Desarrollo acumulativo en la rama `feat/a1-a10-integracion-funcional`. No push,
PR ni ejecución de CI remoto hasta que el operador cierre la integración final.
El checkpoint R389 y su plan de tres sesiones físicas permanecen independientes.

`python -m ardrec dev model-campaign` ejecuta un flujo explícitamente sintético
sobre tres trayectorias matemáticas independientes. Valida todas las fuentes antes
 de reservar un intento, conserva las magnitudes iniciales mediante los contratos
nativos, evalúa guardas trivalentes A1 y selecciona iterativamente mediante A4
nativo. Los riesgos indeterminados nunca se sustituyen por cero: el sufijo
pendiente queda bloqueado. Cada revisión seleccionada se envía únicamente como
bytes por stdin a un binario Rust fijo, acotado, sin rutas, red ni argumentos.
Se reutiliza el diario de `BenignPipeline` para la reserva antes de la ejecución
local y la verificación de las capturas originales. El SHA-256 y longitud del
resultado deben coincidir exactamente con la revisión congelada. El resultado
local no acredita un servicio ni asigna una clasificación técnica.

A6/A7 matemáticos usan `evidence_revision` (revisiones, contradicciones,
contribución y riesgo racional exacto); A8 usa `integrated_analytical_cycle`
(ventana y criterios, ninguna transición aplicada). Las trayectorias consumidas
se guardan y reabren con `AnalyticalArchive` vía R358. A10 presenta la misma
proyección en JSON y texto. `--verify-sha256` revalida la fuente, la selección,
los diarios de intentos y todas las instantáneas, sin iniciar el trabajador.
Un espacio parcial no se reejecuta; se conserva para conciliación explícita.
El archivo de revisión no es una publicación operacional A9 ni prueba de
frescura externa o durabilidad ante corte eléctrico.

La campaña de demostración usa seis revisiones y nueve instantáneas de modelo.
Los resultados son pruebas de software, no datos de la tesis. Las seis reservas
son cómputos locales, no pruebas SSH/FTP/SMB. A6 operacional ND, Rf confirmado
NULL, A9 NOT_PUBLISHED, P7 DRAFT_NOT_FROZEN y P8 NO-GO. AL-06/AL-07 abiertos.

English: multi-unit synthetic model scheduler using the native exact arithmetic,
selection, evidence-revision, stopping and analytical-archive kernels, plus a
bounded local Rust digest worker with the native durable reservation. No protocol
traffic, guest launch, operational authority or experimental admission. Verify
replays retained bytes and archives without starting the worker. A partial
workspace is retained and never automatically rerun. Local signed commits only;
remote integration is deliberately deferred to a single final PR.
