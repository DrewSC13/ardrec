# R406 — Inventario administrativo I1

Reproduce recibos R400/R401, R404 y R405, vinculados a los expedientes fijados por el operador. El inventario distingue configuraciones originales y archivos revisados para loopback. La observación de un servicio activo no acredita un caso de seguridad, una identidad experimental ni una valoración I2. Los discos QCOW2 se referencian por huellas del manifiesto original; no se releen ni se vuelven a arrancar.

Vista nativa: `python -m ardrec.experiments.r406_admin_inventory --root RUTA --manifest SHA256 --report SHA256` (añadir `--csv` para exportar). El lector no efectúa conexiones, no publica A9 y no concede P8. Las fuentes históricas permanecen fuera del repositorio.
