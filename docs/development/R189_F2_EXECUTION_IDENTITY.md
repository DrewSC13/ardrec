# R189-F2 — Identidad de ejecución y procedencia DEV

La CLI `python -m ardrec identidad` observa el proceso local Linux sin sudo,
arranques de VM, red ni ejecución de familias. El contrato F1 queda intacto:
las seis funciones lógicas conservan un principal, cuyo identificador declarado
no equivale a identidad humana autenticada.

`capturar --operator-id ID` exige checkout limpio y UID real, efectivo y
salvado no root y coincidentes. Lee HEAD/TREE y coteja los bytes del paquete
`src/ardrec`, `pyproject.toml` y `uv.lock` con los blobs Git; comprueba el origen
archivable de los módulos ARDREC importados y de la entrada normal. Obtiene el
boot ID, UTC, reloj monotónico, PID, ticks de inicio, UID/GID, kernel y la huella
SHA-256 de `/proc/self/exe`. La huella de runtime combina el ejecutable observado,
versión, prefijos y manifiesto de fuentes. No representa los bytes en memoria,
la totalidad de bibliotecas del SO ni el ejecutor Rust.

Conserva el original canónico exclusivamente en `runtime/r189-f2`, previamente
comprobado como ignorado y no rastreado. El directorio es 0700, los archivos
0600. Publicación exclusiva con fsync; los originales nunca se sustituyen. Una
interrupción entre publicación y retirada del enlace temporal puede dejar dos
enlaces; se admite la lectura sin mutación solo si el segundo enlace es el
temporal esperado en el mismo directorio y el digest original coincide. Los
temporales sin publicación no son recibos admitidos.

`reabrir --operator-id ID --recibo NOMBRE --sha256 DIGEST` valida el original
contra un digest obtenido al capturar y conservado separadamente. `--detalle`
permite leer el original privado; no compartirlo en el repositorio ni en logs
públicos. El resultado histórico no afirma vigencia actual. `verificar` recibe
los mismos argumentos y `--max-age-seconds N`: compara boot, identidad, fuente,
runtime y frescura UTC/monotónica con una nueva lectura local sin escritura. El
límite se especifica por el consumidor, no es una autorización ni una política
experimental. Otro arranque, fuente, runtime, operador, artefacto ausente o
alterado y reloj incompatible producen rechazo. La captura no verifica la firma
Git; el aplicador comprueba firma antes y después del commit. Un hash no prueba
independencia frente a quien controla tanto el original como el digest.

La cuarentena, instalación privilegiada, Rust y autenticación humana permanecen
ND: no son observados por esta entrada. No se cambia B4/B9 ni se otorga
privilegio. El alcance es DEV; A2/A3 reciben contexto potencial para una futura
integración, sin modificar A6, A7, A9, P7 o P8. No se contabiliza ningún piloto.

## English summary

The native CLI captures a local, versioned, private DEV execution identity
receipt, binds it to F1, checks checkout source blobs and the running Python
executable, and separates historical reopening from bounded current comparison.
It neither grants operational authority nor independently attests a host.
Quarantine, privileged installation, Rust and human authentication remain ND.
