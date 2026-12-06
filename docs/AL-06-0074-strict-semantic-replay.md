# AL-06-0074 — Reproducción semántica estricta / Strict semantic replay

## Alcance / Scope

A2/A3/A6/A8/A9: la validación transversal AL-06-0073 vuelve a calcular R0 y CN
mediante el núcleo ordinal existente, reproduce los órdenes de dependencia de
casos y controles con los núcleos de inicialización y exige enteros exactos en
presupuestos. El índice local de intentos e historia evita búsquedas repetidas;
la validación de candidato reutiliza el resultado de cobertura del catálogo de
la misma reproducción. No se conserva ninguna caché global de confianza.

The original source replay, archive format and generation identity remain
unchanged. Rehashed inconsistent ordinal values, cyclic dependencies,
out-of-domain precedence and Boolean counters must be rejected. Existing
historical snapshots are reconstructed without schema migration. No authority,
physical freshness, technical classification, numeric publication, dispatch,
pilot or experimental admission is granted by this increment.

## Pruebas / Tests

Ocho pruebas nuevas de rechazo, reproducción y cobertura; se conservan las
pruebas previas. Las regresiones selectivas se ejecutan contra la revisión
exacta. La campaña completa se reserva para el cierre de DEV-09. El rendimiento
completo del ciclo de lectura no se considera validado por estas pruebas.

AL-06 y DEV-08 permanecen abiertos: faltan integración de revisiones/vigencia,
historia numérica y convergencia con fuentes acreditadas, y resolución de
controles. AL-07, G01–G06, P7 y P8 conservan las restricciones vigentes.
