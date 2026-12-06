# AL-06-0088 — Conciliación nativa y detención condicionada / Native recovery checkpoint

## Contrato

La consulta retenida usa `inspect_recovery` sobre el mismo diario nativo validado. Una indicación estructural no sustituye la decisión de conciliación: se conservan las huellas de la consulta abierta y del resultado completo, la cantidad de consultas consumidas, el límite durable y las consultas restantes. Un límite desconocido permanece nulo. Se mantiene la indicación estructural anterior y se añade una determinación explícita `next_action`, vinculada al consumidor y al estado original. La consulta sigue siendo de solo lectura, incluso con una consulta de conciliación abierta.

`native_recovery_checkpoint` exige las huellas externas del HEAD, instantánea, fuente y consumidor. `advance_native_recovery` es una operación explícita, separada de la consulta, que exige además la huella del punto de recuperación. Solo delega a `advance_invocation_recovery` ante `BUDGET_EXHAUSTED` comprobado. Se conserva la generación, el estado confirmado de los servicios, los intentos y el historial de conciliación. La nueva entrada durable únicamente registra la detención de la invocación. Ante pérdida de acuse se reabre y se recupera la decisión terminal; el punto de recuperación anterior no permite repetir la escritura.

## Boundary

No new reservation, status query, transport, execution, analytical publication or technical risk confirmation is introduced. The existing source-bound reconciliation kernel is reused. The retained report advances to `analytical-cycle-3` / `recovery-contract-2`; other query modes are unchanged. Historical tests are retained. These are native structural recovery capabilities, not acceptance of technical truth or completion of DEV-08/09. P8 remains NO-GO. Temporal review remains an explicit blocker; no permission or query result is fabricated.
