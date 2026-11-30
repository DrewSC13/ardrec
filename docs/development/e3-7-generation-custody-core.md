# E3.7 — Núcleo de custodia de generaciones / Generation custody core

Estado: `SIMULATED_COMPONENT_ONLY`. Base de revisión: `0348e50263332ffac26e91d5e6d354c71ba07c22`.

El incremento proporciona un protocolo de intención persistida, extensión acumulativa SHA-256, observación del HEAD y finalización. El backend es un archivo de simulación separado, no un TPM ni una fuente de frescura independiente del filesystem. El llamador proporciona la observación del HEAD; este módulo no autentica esa observación ni modifica el HEAD nativo. La génesis de ceros es una hipótesis del simulador, no una comprobación del hardware.

## Secuencia / Sequence

1. Preparar: validar secuencia, identidad, huellas y estado anterior; sincronizar intención antes de extender.
2. Extender: comparar digest anterior/esperado bajo bloqueo cooperativo; rechazar divergencias.
3. Recuperar: digest anterior implica extensión pendiente; esperado implica no repetir; distinto implica rechazo.
4. Finalizar: exigir observación del nuevo HEAD y coincidencia con digest esperado antes de registrar el avance.

## Límites / Limitations

- No integración con DurableStore, archivo analítico ni guardas operativas todavía.
- El backend simulado no acredita frescura ante restauración simultánea de ambos archivos ni protege contra un actor privilegiado, reemplazo de directorios o un escritor no cooperativo.
- No se demuestra la autenticidad de una intención todavía no anclada. La integración debe reconstruir el evento desde el diario y los objetos nativos validados, en vez de confiar en la entrada del llamador.
- El bloqueo simulado no sustituye la política de acceso, exclusividad y recuperación de un TPM real. No se valida su metadata NV, génesis o durabilidad física.
- Se usa un ledger acotado de hasta 10 000 eventos y 16 MiB; la política final de capacidad, crecimiento y desgaste debe definirse antes de aceptación operativa.
- No se ejecuta el laboratorio, no hay despacho, no se publica riesgo ni se admite evidencia experimental.
- FRESHNESS-CUSTODY, FILESYSTEM-POWER-LOSS, AL-06, AL-07 y AL04-R01/R02/R03 siguen abiertos. P8=NO-GO.

## Verificación / Verification

`PYTHONPATH=src python -B tests/unit/test_generation_custody.py`

Las pruebas son del componente simulado. La verificación local completa y CI deben realizarse sobre la base exacta del repositorio. La siguiente fase debe integrar el evento a la frontera nativa entre persistencia de objetos/intención y sustitución de HEAD, verificar reconstrucción y recuperación bajo el bloqueo nativo y conservar las guardas existentes.
