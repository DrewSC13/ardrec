# AL-06-0041 — Publicación exclusiva y recuperación de exportación A10

La exportación existente prepara y sincroniza los bytes canónicos en un directorio privado temporal del mismo sistema de archivos, verifica los bytes y publica el nombre final mediante enlace exclusivo. No sobrescribe. Un error previo al enlace no expone un informe parcial con nombre final. Una interrupción entre enlace y eliminación del nombre temporal conserva ambos nombres: el lector estricto rechaza el estado de dos enlaces hasta revisión. Una interrupción posterior puede dejar un archivo completo de resultado incierto; no se reintenta automáticamente ni se considera PASS por existencia. Conservar y revisar los pendientes; no borrar pruebas ni modificar la fuente.

No cambia A9, el cálculo de riesgo ni la autoridad. No se acredita restauración física. P8 NO-GO. / Exclusive staged A10 export, failure preservation and no automatic retry. No operational permission.
