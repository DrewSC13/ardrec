# R445 — Exportación local de historial / Local history export

`python -m ardrec.experiments.documentary_history_cli export --session PATH --material-report FILE --material-sha256 PIN --session-sha256 PIN --exclusions-sha256 PIN --destination PATH` reproduce R444 en lectura y exporta JSON, CSV y recibo en directorio privado nuevo. `verify --directory PATH --receipt-sha256 PIN` verifica el recibo fijado y reproduce el CSV desde el JSON. No equivale a una nueva reproducción de la sesión fuente. Los pines deben conservarse independientemente; no se descubren automáticamente. No se crea otra base de datos ni se confirma riesgo, A9 operacional o P8.

Read-only source, deterministic export, independently retained pins, no overwrite. Offline export verification is not a new source replay or evidence admission.
