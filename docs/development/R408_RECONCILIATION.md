# R408 — Reconciliación prospectiva I1–I2

Exporta una nueva copia candidata de la matriz R395 utilizando los 54 recibos
administrativos ya integrados en R406 y la bitácora de valoraciones R407.
Distingue huella histórica no registrada, coincidente y distinta. La huella del archivo principal observado queda exclusivamente en `bindings.json`.
El campo `configuration_sha256` de la matriz mantiene una referencia histórica
solo si coincide; en otro caso queda vacío, hasta disponer de material y una
vinculación adecuada. El original se conserva. Una huella administrativa no
acredita una configuración efectiva completa. Si cambia la vinculación, se retiran de la copia los campos de
alcance, prerregistro y estimación estática que dependían de la anterior; el
registro de vinculación conserva los valores retirados. No se cambian los
contextos, las familias ni las identidades efectivas.

El lanzador `exportar.py` permite materializar nuevas revisiones exclusivas
cada vez que se incorporan valoraciones en la consola R407 existente. Reutiliza
los motores R395/R199; conserva los soportes y referencias a los registros de
revisión, comprueba la reproducción determinista y genera un manifiesto SHA-256.
No se inventan valoraciones. No usar el archivo candidato para congelar I2 ni
como autorización de ejecución. No acredita A6, Rf, A9, P7 ni P8. No inicia
servicios ni modifica discos. Las pruebas de unidad usan datos de prueba y no
constituyen observaciones experimentales.
