# AL-06-0036 — Analisis y exportacion nativa DEV / Native DEV analysis and export

Sobre la consulta retenida AL-06-0032, `python -m ardrec consulta-nativa --root RUTA --bundle BUNDLE --sha256 PIN --texto --analisis` presenta la envolvente matematica A7 condicional, derivada de la caracterizacion de la misma generacion nativa mediante `native_risk_integration.baseline` y `envelope`. Tambien se admite `--json --analisis` y `--tui --analisis` (consulta por lineas). El formato anterior sin `--analisis` permanece intacto.

`python -m ardrec consulta-nativa --root RUTA --bundle BUNDLE --sha256 PIN --exportar RUTA_PRIVADA_NUEVA.json` verifica y exporta el informe canonico con analisis. El directorio de destino debe existir, ser privado y no pertenecer a la raiz consultada. No sobrescribe, no sigue enlaces simbolicos, verifica bytes y sincroniza archivo y directorio. Un fallo parcial se conserva; no se repite en el mismo archivo. Los dos hashes impresos distinguen bytes de exportacion y sello del informe.

La envolvente es posibilidad matematica bajo la linea base declarada, no intervalo de confianza, observacion, riesgo candidato o confirmado. A6=ND, Rf confirmado nulo, despacho falso, P8=NO-GO. No modifica A9, reserva A5, backend, autoridad R189, red o laboratorio. No acredita frescura, PILOT ni EXP.

The optional A10 analysis consumes the existing exact A7 functions on the pinned retained generation. Private exclusive export verifies persisted canonical bytes without modifying the source session. No operational authority or physical evidence is inferred.
