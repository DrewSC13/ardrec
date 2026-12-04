# AL-06-0053 — Tabla vacía de decisión A1 / Empty A1 decision table

REF-R07 del corpus original exige ND ante cero filas. AL-06-0052 observó TABLA_INVALIDA. El núcleo puro conserva la validación del esquema, ambiente, tipo de tabla y máximo de filas; una lista vacía válida recorre el caso sin coincidencias y retorna ND sin salida, selección ni autorización lógica. La prevalidación A2 conserva la exigencia de al menos una regla por servicio; no se cambia la configuración válida ni la autorización física. El corpus, su resultado literal y las guardas de despacho permanecen intactos.

Scope: DEV model regression only; no dispatch, native physical reservation, technical evidence or experimental validation. P8 NO-GO.
