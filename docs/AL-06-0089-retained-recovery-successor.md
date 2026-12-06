# AL-06-0089 — Recuperación DEV durable desde CLI / Durable DEV recovery from CLI

La operación explícita `consulta-nativa --avanzar-recuperacion DESTINO --checkpoint-sha256 HUELLA` requiere los argumentos `--root`, `--bundle` y `--sha256` de la copia retenida. Solo admite un checkpoint reproducido `BUDGET_EXHAUSTED`. No inicia consultas ni intentos y no modifica el expediente original. El destino debe ser nuevo, privado, absoluto y ajeno a las fuentes.

La operación copia y coteja el inventario, reutiliza `advance_native_recovery` bajo el bloqueo del diario, conserva la generación, las proyecciones y los intentos, y reconstruye las huellas del consumidor, procedencia y material. El manifiesto provisional se verifica mediante la consulta nativa existente. Solo después de sincronizar el contenido se instala `bundle.json` sin sobrescribir; el recibo `recovery-receipt.json` vincula el origen, la acción y el sucesor. Un fallo antes de la instalación conserva el destino incompleto para revisión. Después de perder un acuse, consultar el sucesor final mediante la huella del bundle retenida externamente; no reejecutar sobre el mismo directorio. Una interrupción entre link y unlink requiere revisión de los enlaces, no promoción automática. No es una transacción sobre el diario original ni un HEAD operacional.

La consulta ordinaria sigue siendo de solo lectura. Se conservan P8 NO-GO, ND técnico, ausencia de despacho y de aceptación experimental. No se declara cierre DEV-08/09.

## English

The explicit recovery operation creates a new private DEV successor from a pinned retained input. The verified exhausted-budget action is the only journal mutation. It replays the successor before installing its final bundle without replacement and preserves the original source, the confirmed generation and attempts. An incomplete destination is retained for review. A lost acknowledgement is reconciled by reading the final successor using an externally retained bundle pin, not by repeating the operation. No live execution, technical risk confirmation or experimental acceptance is granted.
