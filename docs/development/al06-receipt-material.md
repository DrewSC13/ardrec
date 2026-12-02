# AL-06-0023 — Productor de manifiestos por contenido / Receipt-bound material producer

## Español

`native_receipt_material.build` reconstruye la procedencia desde el diario nativo
con los pins originales. Deriva los manifiestos R361 y AL-06-0022 de referencias
`sha256:<64 hex minúsculas>` presentes en el catálogo y los recibos, sin recibir
un mapa de referencia a hash del llamador. Los objetos privados preexistentes
`<hash>.bin` se verifican con R361, límites acumulados y replay. La referencia
simbólica histórica queda sin vinculación; no se inventa una huella. La ausencia
no es evidencia negativa. El informe incluye manifiestos aptos para los consumidores
existentes y no escribe el diario ni publica riesgo. No contiene bytes privados.

El nuevo formato es una convención prospectiva compatible con el dominio de
identificadores existente. Rust implementa `receipt_material::content_reference`
y R391 reutiliza esa función sin cambiar su esquema histórico. Python y Rust
comparten un oráculo SHA-256. El productor Rust operacional aún no emite estas
referencias en sus resultados de servicio. Los helpers operan sobre bytes ya
capturados, no ejecutan herramientas.
El resultado directo de prueba usa un diario sintético y bytes locales reales;
no acredita origen físico, identidad del proceso, aplicación de parámetros,
semántica por familia ni vigencia física. AL-04/06/07 siguen OPEN; P8 NO-GO.

## English

Replay native receipts; derive R361 support and AL-06-0022 parameter manifests
from content-addressed references and private files. Legacy symbolic references
remain unbound. No arbitrary reference mapping, state write, dispatch, technical
classification or risk publication. This is a prospective reference convention;
Rust provides a bounded content-reference helper reused by R391; operational
result emission and physical freshness remain unimplemented.
