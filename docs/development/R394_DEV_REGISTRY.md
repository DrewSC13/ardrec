# R394 — Registro de evidencia DEV y preparación experimental / DEV evidence registry

El registro consolida únicamente sesiones propias DEV verificadas por los lectores nativos R391–R393. Conserva el intento SMB fallido como antecedente, sin convertirlo en un dato faltante imputado ni en una observación experimental. Los quince soportes se verifican por bytes y se vinculan a recibo, revisión, protocolo, sesión e intento. Los veinte resultados de configuración corresponden a declaraciones, no a una auditoría independiente de la configuración efectiva. Las magnitudes R390 son exclusivamente del modelo sintético. El registro, su cadena y su exportación CSV son reproducibles, privados e inmutables en el expediente de entrega. No constituyen una publicación operacional A9.

The source replay binds the R393 successor to R392, the R391 partial recovery, the R389 plan, and the R390 model. No runtime command, guest boot, credential, network action or new Rust execution is required. No inferred risk, baseline, independent reference or paired sample is created. A6 remains ND and P8 remains NO-GO. The CLI reads an externally pinned registry, verifies its seal and event chain, and renders the record; source replay is separate.

## Uso / Use

`python -m ardrec.coordination.r394_dev_registry --report ABSOLUTE_PRIVATE_REPORT --sha256 EXTERNAL_REPORT_SEAL`

`--json` returns the canonical registry. No private data is versioned. The fifteen-row CSV contains identifiers, support roles, byte lengths and hashes, not raw configuration. The study readiness fields are conservative gates and are not completed I1–I8 instruments. The single local commit is retained on the cumulative integration branch. Remote integration is deferred.
