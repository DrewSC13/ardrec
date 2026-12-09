# CP36 — Sesión DEV de preparación / DEV preparation session

Entrega parcial de 0086. No constituye autorización operacional, aceptación física ni cierre de DEV.
Partial 0086 implementation; not operational authorization, physical acceptance or DEV closure.

La entrada explícita `python -m ardrec observabilidad --cp36-sesion preparacion-live` usa la TUI R36.2 original. La preparación C5 se reproduce con sus pins; el trabajador de sesión consume la puerta nativa C9, C7/C10, las identidades prospectivas de 0079 y el recibo retenido 0085. Los UUID observados y el estado de los timers se consultan por lectura local. Los estados no observados permanecen ND. No se inicia, detiene ni restaura una VM; no se modifica ninguna red, filtro, guardián, clave o almacén de riesgo. No se concede presupuesto.

The worker uses the native analytical event journal; the report is a separate projection, never a second risk store. A1/A2 are retained preparation; A3/A4/A5 are native retained denial, not a durable live reservation. A6–A9 remain ND/no publication. A10 records the session projection, not a completed operational loop. A completed partial report is immutable and binds the source bytes, native journal and three case reports. Live inventory samples after publication are transient and explicitly distinct from the initial sample. Exit 3 is the expected blocked disposition, not PASS; exit 2 represents incomplete/error.

Reapertura / reopening: `python -m ardrec observabilidad --cp36-sesion reabrir --root SESSION_ROOT --report-raw-sha256 SESSION_REPORT_RAW_SHA256` (replace both values with the actual output). `--texto` emits the pinned JSON report. Reopening does not invoke the session producer or VM commands. If interrupted before publication, `session-partial.json` and the native journal are retained; no automatic retry or recovery of a physical operation is claimed. A complete report is only a preparation receipt, not A9.

Cierre pendiente / remaining: effective scope and revocation, runtime policy compatible with the two DENY tables, effective isolation and characterization, native durable reservation and supervised Rust receipt path, A6–A9 physical continuity, lifecycle and restoration. The original 0074 controls remain intact. EXP=0, PILOT=0, P8=NO-GO. No remote CI or remote write.

### Corrección de proyección 0086-R01 / Projection correction

La vista de sesión presenta los hechos A3 del expediente nativo C9, no los de la vista congelada C5. La pestaña JSON separa explícitamente ambas fuentes. Los soportes y el historial se obtienen del expediente de la sesión. `NOT_LISTED` indica ausencia del UUID en el inventario consultado; no demuestra ausencia global, apagado, aislamiento ni error del hipervisor. La reapertura usa únicamente el muestreo registrado. Esta corrección no modifica expedientes anteriores ni habilita observaciones físicas.

The session view presents C9 native gate facts rather than frozen C5 facts. JSON separates both sources; supports and history use the session archive. Reopening uses the recorded sample only. This correction does not enable physical execution.
