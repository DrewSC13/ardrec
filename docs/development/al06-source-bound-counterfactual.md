# AL-06-0021 — Recalibración contrafactual ligada a recibos / Receipt-bound counterfactual recalibration

## Español

`native_counterfactual.build` reproduce la admisión nativa existente y vincula
cada hipótesis explícita a una revisión documental vigente, su recibo, la fila
de procedencia completa, la referencia de parámetros efectivos y el contexto
de generación. La referencia no acredita los bytes de parámetros ni su
aplicación real. El sello de hipótesis se suministra por separado.

Se reutiliza el modelo exacto A7 existente, incluyendo equivalencias, máximo,
conflictos y sustituciones ordinales hipotéticas. Una revisión ausente produce
incertidumbre; no se infiere negatividad de un MISMATCH. No se elige la última
revisión ante conflicto. A8 conserva sus hechos y ventana originales: los
contrafactuales no son muestras confirmadas. A9 numérico permanece denegado.

El oráculo 19/36 y todos los perfiles de prueba son hipotéticos. El nuevo
contrato no es un productor de evidencia técnica ni una publicación durable
A9. Pendientes: productor técnico por familia, bytes de parámetros efectivos,
vigencia física, contrato de publicación numérica y aceptación operacional.

## English

Explicit counterfactual hypotheses are pinned to current replayed native
receipts and documentary revisions. The existing exact model evaluates
conflicts, equivalent reviews, maxima and hypothetical substitutions. Missing
reviews remain unknown. No physical truth, effective parameters, confirmed
risk, convergence sample, state transition or numeric A9 publication is
accredited. No operational dispatch or experimental acceptance.
