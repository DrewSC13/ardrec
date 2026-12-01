# AL-04 — Conservación documental de mediciones / Clock receipt retention

El archivo privado conserva las capturas originales del trabajador de conciliación y sus referencias de contexto. Su identificador SHA-256 permite recuperación exacta y reconstrucción de la clasificación, incluidas discrepancias UTC y suspensión detectada. No corrige timestamps. Un exceso de tamaño se conserva como prefijo acotado explícitamente incompleto. Un fallo posterior a la confirmación durable no revierte el diario ni se interpreta como éxito de la conservación.

The archive is optional at the historical API, explicitly required by callers seeking retention, and does not provide an external freshness anchor. The receipt is emitted after durable reconciliation; interruption before capture or between capture and archive publication may lose it. This increment does not retain arbitrary rejected protocol reports, qualify physical suspension, measure tool execution, authorize dispatch, or close AL-04.
