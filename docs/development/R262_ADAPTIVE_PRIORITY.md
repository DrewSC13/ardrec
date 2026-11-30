# R262 — Selección adaptativa prospectiva

Se reutiliza el selector exacto A4 existente.

Los casos no elegibles se excluyen antes del cálculo.
Si un caso elegible tiene una prioridad indeterminada,
no se selecciona arbitrariamente otro caso del conjunto.

ND no equivale a cero. Las prioridades completas se
recalculan mediante el selector nativo y sus desempates.

La precedencia operacional del catálogo de la tesis es un entero estricto entre 1 y 4, conforme a la Tabla 3.8, página impresa 136. La precedencia no sustituye dependencias y solo desempata candidatos elegibles con prioridad igual.

Los informes A4 actuales utilizan el esquema v2. El verificador conserva la reproducción de informes v1 con el dominio histórico 0..1023 exclusivamente para lectura y auditoría. El consumidor prospectivo conserva ND cuando falta precedencia y bloquea la selección mientras el candidato siga siendo elegible.

Consulta / Review:

    python -m ardrec estudio --prioridad-piloto ARCHIVO --sha256 HUELLA --texto

Las entradas prospectivas no conceden autoridad operacional.
La selección analítica no inicia A5 ni confirma A6, Rf o A9.

Weights remain unfrozen. Operational dispatch and
experimental admission remain disabled.
