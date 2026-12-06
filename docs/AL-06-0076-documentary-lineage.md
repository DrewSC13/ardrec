# AL-06-0076 — Linaje documental, objetivos y controles / Documentary lineage

## Español

La revisión analítica nativa A6–A8 contrasta cada revisión documental con el
recibo original reconstruido bajo el bloqueo de `DurableStore`. Se exige
cobertura exacta de recibos enlazados, correspondencia servicio–condición–caso,
generación de incorporación, huellas de solicitud y respuesta, edad documental,
selección reproducible y ausencia de duplicados. La conciliación se lee desde
el historial temporal ya verificado por el productor de procedencia existente.

`native_risk_integration.build(..., include_lineage=True)` añade una vista de
cobertura documental y asociación condición–objetivo–control. Su esquema
termina en `-lineage`; `verify` recibe la misma opción. El formato predeterminado
no cambia, y las rutas históricas de publicación no adquieren autorización
adicional. La vista extendida no es una publicación A9.

La edad en generaciones es una política documental, no un reloj físico. Una
revisión documental seleccionada no acredita un objetivo técnico ni satisface
una guarda. Los controles permanecen ND; no se promueve Rf, no se generan
muestras de convergencia acreditadas y P8 continúa NO-GO. Las pruebas usan
fixtures locales; no ejecutan operaciones de red. AL-06 sigue abierto.

## English

The native analytical review now cross-checks every documentary revision
against the original receipt replayed under the existing durable-store lock.
Receipt coverage, frozen case/condition identity, incorporation generation,
request/report digests, age policy, deterministic selection and duplicates are
checked together. The optional `include_lineage=True` view exposes documentary
coverage and links to objectives and controls without granting technical truth,
freshness, convergence, publication authority or execution permission. The
default report format is retained. No experimental admission is claimed.
