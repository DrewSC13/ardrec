# R388 — Observabilidad DEV integrada / Integrated DEV observability

`python -m ardrec dev observability` consulta informes nativos sellados de R384,
R386 y R387, con pins externos y manifiestos privados. No reconstruye hechos de
sesión ni vuelve a ejecutar los productores. R384 histórico y su fixture benigno,
R386 fixture Rust local y R387 identidad almacenada permanecen independientes.
La consulta comprueba la relación documental de R387 con el sello de entrega R386,
no una identidad efectiva ni una correlación causal de intentos.

`--texto`, `--json` y `--tui` usan la misma proyección. La TUI inline requiere TTY,
no activa pantalla alternativa, y permite 1–4, r (recargar) y q (salir). Cada
redibujo vuelve a verificar los informes; no inicia QEMU, Rust, clientes de red,
intentos ni publicación. La exportación es una lista permitida de datos, no un
volcado de informes privados. El usuario conserva el control del destino de stdout.
Los denominadores corresponden a los alcances históricos de sus fuentes. No son
resultados de una campaña R388, ni cobertura física de las 25 familias.

No se admite A6 operacional, Rf confirmado, A9 publicado, P7 congelado ni P8.
La implementación de sesión efectiva, soportes de esa misma sesión y admisión
prospectiva queda separada de esta vista. No se sustituyen las reglas ni la TUI
operacional, y los contratos previos permanecen intactos.

English: source-pinned, read-only DEV observability using three distinct native
reports. The inline terminal navigation and JSON/text exports use the same
redacted projection. Refresh is a read operation only; no physical observations,
operational evidence, final risk, authority, or new state generation is inferred.

R388-R02: if the R384 native report is absent from the historical manifest by
name, require the canonical private native report, its external seal, and a
manifest-covered representation with identical bytes (optionally one final LF).
Missing equivalence, changed bytes or an invalid seal stop the read. R386 and
R387 retain their original direct manifest requirements. No archive is rewritten.

R388-R04: la CLI exige adicionalmente `--r384-delivery-sha256`. El manifiesto
original cubre `delivery-report.json`; su sello externo y esquema se verifican
y su campo exacto `native_report_sha256` debe coincidir con el sello externo
del informe nativo canónico. Se comprueba el informe privado en su ruta original;
si también hay copias manifestadas directas deben coincidir. La ruta R02 de
equivalencia se conserva para consumidores anteriores sin el pin de entrega.
No se reescribe el manifiesto, no se publica evidencia privada ni se admite
autoridad. La proyección sellada registra el pin de entrega recibido.

English: the CLI requires the externally pinned R384 delivery and checks its
manifest membership, schema, exact native-report seal linkage and the canonical
native report. The result records the delivery pin, without operational effects.
