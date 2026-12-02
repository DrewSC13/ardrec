# AL-06-0024 — Resultado vinculado al material / Material-bound journal result

`receipt_material::record_content_result` comprueba referencias SHA-256 de los bytes efectivos, stdout, stderr y soportes antes de registrar el resultado completo en el diario nativo. Rechaza material incompleto, truncado, duplicado o fuera de límites. La recuperación y conciliación conservan el resultado original. La ruta histórica permanece compatible; no se interpreta una referencia histórica como prueba de contenido.

This opt-in entry point binds supplied bytes to the result, not physical origin, actual application of parameters, declared parameters, or execution authority. It does not write material files or dispatch services. No A6 promotion, confirmed risk, A9 publication, or experimental acceptance. P8 remains NO-GO. The caller must retain original content privately and the future operational adapter must use the strict entry point.
