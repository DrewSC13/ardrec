# AL-04 — Intervalo observado del supervisor P9 / Observed supervision interval

El supervisor individual y el supervisor POSIX ya existentes conservan muestras
Linux MONOTONIC, BOOTTIME y REALTIME al adoptar un hijo y al observar un resultado
terminal. Los intervalos incluyen la incertidumbre de ambas muestras. Se verifica
PID del supervisor y boot ID; un error de medición se conserva como error separado,
no altera el resultado terminal ni concede autoridad. La consulta terminal es
estable y no vuelve a medir al repetir `poll`. No se añade ningún ejecutor ni se
modifica la política de plazos y señales.

El documento `ardrec-al04-supervision-interval-1` distingue los intervalos de
supervisión de la duración de una herramienta. Las cotas positivas de suspensión,
las inconsistencias y los saltos UTC son indicadores de revisión, no pruebas de
frescura física. Los ensayos utilizan exclusivamente los binarios de prueba locales.
No se inicia una VM, no se abre una red ni se conecta SSH, FTP o SMB.

AL04-R01 sigue abierto para el inicio/fin efectivo de herramientas autorizadas y
su recibo durable; AL04-R02 requiere validación de suspensión del laboratorio.
AL-07, DEV08–DEV11, P7 y P8 no se promocionan. No se altera ningún formato de diario.

## English

The existing single-child and process-group supervisors capture bounded Linux clock
samples at adoption and terminal observation. A separate, immutable observation
records local supervisor PID, leader PID, boot identity and exact duration bounds.
Measurement failure does not overwrite the terminal outcome or authorize dispatch.
This is not effective tool start or runtime attestation, global cleanup proof,
physical freshness, a durable tool receipt, or permission to execute a service case.
