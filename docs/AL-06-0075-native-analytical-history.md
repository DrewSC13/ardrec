# AL-06-0075 — Historia analítica nativa / Native analytical history

## Alcance / Scope

La lectura `DurableStore.analytical_history()` reconstruye la trayectoria desde
el digest de generación anclado en HEAD y su cadena de predecesores. Comprueba
las identidades de ejecución, servicio, configuración, generación y fuente,
reproduce cada instantánea archivada mediante el validador semántico nativo y
preserva las referencias de las generaciones anteriores. Las modificaciones
pendientes en el diario no se convierten en generaciones publicadas. La consulta
`consulta-nativa --historial` añade una salida versionada a los modos de texto,
JSON y exportación existentes; no modifica los informes históricos por defecto.

The stored genesis projection retains the exact mathematical baseline. Later
ND values are preserved, not replaced by zero or by the previous risk. No
projection in this native development profile is an accredited convergence
sample. The actual A8 epsilon and required number of variations are exposed,
without manufacturing a numeric trajectory or closure. The output is bounded
by the existing persistence object-size contract and fails closed on overflow.
The history view never mutates the journal, reserves attempts or publishes HEAD.

## Pruebas / Tests

Nueve pruebas de desarrollo: origen, sucesión, estado pendiente, recuperación
idempotente, ausencia y corrupción de objetos históricos, modo legado y consulta
con exportación. Se incorporan al CI existente sin cambiar los conteos de las
pruebas históricas. No se acredita frescura física, clasificación técnica,
convergencia operacional ni validación experimental por esta lectura.

AL-06 y DEV-08 permanecen abiertos. La revisión de evidencia vigente, controles
resueltos y trayectoria numérica acreditada necesitan fuentes adicionales;
AL-07 y las guardas de experimentación no cambian.
