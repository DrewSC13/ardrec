# AL-06-0083 — Frozen-inventory model trajectory / Trayectoria matemática congelada

## ES

El motor R358 incorpora `evaluate_frozen` y `verify_frozen`, utilizando el inventario congelado como un límite separado de las revisiones. Los pasos con condiciones omitidas conservan todas las magnitudes dinámicas como ND (`null`); el paso inicial no crea muestra. La primera proyección computable reinicia la ventana y establece un ancla. Las revisiones equivalentes no crean muestras; una contradicción o modificación de la selección reinicia la ventana. Se verifica la continuidad de las revisiones con las fuentes originales y se conserva el cálculo racional de A7 y A8.

La CLI existente `consulta-nativa --hipotesis ... --hipotesis-sha256 ...` admite de forma explícita el esquema de entrada `ardrec-al06-retained-native-query-1-hypothesis-trajectory-input-2`, con ámbito `FROZEN_INVENTORY_MATHEMATICAL_TRAJECTORY_ONLY`. Se conservan las claves de identidad y huellas del esquema de hipótesis anterior. Cada valor de `models` contiene exclusivamente `steps`, una lista de 1 a 32 pasos; cada paso contiene `revisions` y `selections` acumuladas. El primer paso debe estar vacío. Las condiciones se derivan de la caracterización original y no del documento de hipótesis. Los índices de la trayectoria matemática no son generaciones nativas. No se produce ni publica una instantánea nativa, no se admite evidencia técnica y no se acredita frescura física. Se mantiene la interfaz de hipótesis puntual anterior y el comportamiento histórico del motor R358.

Las revisiones suministradas siguen siendo hipótesis explícitas, nunca recibos acreditados. No se declara cierre DEV-08 ni DEV-09; la admisión técnica, resolución técnica de controles, transición y publicación positiva están pendientes. Ninguna hipótesis habilita A5 o autoriza operaciones.

## EN

R358 now supports an explicit frozen-inventory mathematical replay. Missing conditions and genesis do not yield risk samples. A complete modeled point establishes an anchor; contradictions and changed selections reset convergence, and equivalent revisions cannot produce additional samples. The existing native query validates the original characterization and uses its condition inventory, not the caller's inventory. The v2 hypothesis input carries cumulative model steps, never physical evidence. Historical point hypotheses and the legacy R358 model/archive contract remain unchanged. No native state write, confirmed risk, dispatch authority or experimental acceptance is produced.
