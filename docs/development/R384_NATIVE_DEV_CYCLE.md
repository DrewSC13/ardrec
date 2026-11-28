# R384 — Ciclo nativo DEV / Native DEV cycle

`python -m ardrec dev` integra dos recorridos separados. El primero consume
un informe R383 fijado externamente, construye las siete cargas analiticas
por perfil y verifica su recuperacion con R379 y comparacion semantica
contra las fuentes. No convierte recibos historicos en intentos A5 ni en
identidad de servicio definitiva. A1 y A4 deniegan despacho; A8 no aplica
transiciones. Las magnitudes no acreditadas conservan ND.

El segundo recorrido invoca el ciclo R88 con el fixture benigno original,
sonda Rust fijada y comprobacion Python/Rust deny-only. Usa los modulos
nativos R69/R70/R71/R38; la seleccion y el riesgo son hipoteticos. La
verificacion posterior no reinicia A5. El fixture benigno no prueba los
servicios historicos ni ejecuta sus recibos. Los directorios de ejecucion
son privados; la CLI exige un directorio nuevo y un pin externo del R383.
`--verify-only` exige tambien el sello previo de R384. No abre P8.

English: `dev` composes the source-pinned receipt review archive and the
existing native benign software vertical in distinct contexts. It uses
native immutable projections, conservative rules, archive recovery and
R88 Python/Rust diagnostic parity, without claiming operational Rust A5,
physical identity, confirmed risk or experimental admission. Recovery
requires the prior report digest and does not restart the benign fixture.
