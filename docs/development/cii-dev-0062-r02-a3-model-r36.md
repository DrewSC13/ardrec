# CII-DEV-0062-R02 — A3 y A10 en R36.2

Integración de consulta DEV retenida, no habilitación física. Conserva los contratos nativos y las fuentes históricas. `prospective_dev_a3.load()` consume los tres documentos fijados del corte 0062/R01 y emplea el kernel lógico existente, sin convertir una revisión de especificación en autoridad. La salida sellada es de presentación, no un insumo de reserva A5. No acepta flags de autorización. No hay ruta positiva: falta una política operacional aplicable, procedencia de confianza, identidad de solicitud compatible, aislamiento y caracterización efectivos.

`r36_dev_integrated.load_models()` incorpora los cuatro reportes nativos A10 de MODELO de 0060-R01/R02 mediante sus manifiestos y sellos fijados, con verificación de presentación nativa y una proyección sin secretos. No repite verticales. Los resultados no se transfieren a una unidad física. La vista de fuentes es una copia verificada al abrir, no telemetría física fresca. La vista original R36.2 conserva el muestreo existente de CPU/RAM y de procesos QEMU R391; este muestreo no acredita VM activa, aislamiento ni restauración.

## Teclas

- `3`: A3 prospectivo declarado, causas y detalle A3 histórico.
- `u`: cuatro informes MODELO; `[`/`]` recorren verticales, `/`, `f/F`, scroll y `v` conservan la navegación existente.
- `s`: protocolo siguiente; `o`: eventos/observación de procesos; `?`: ayuda; `q`: salir.

El mismo lanzador existente `scripts/demo_p14_r36_readonly_dashboard.py --dev-retained --tui` integra ambas vistas. Si falta una fuente, el panel afectado muestra el bloqueo sin sustituir datos; tras salir la CLI devuelve 2. No hay nuevos argumentos de red ni mutaciones de datos privados. Los informes no acreditan LIVE, A6 técnica ni publicación A9. No se altera P7/P8, PILOT ni EXP. El checkpoint definitivo requiere aceptación física legítima y restauración.

## Corrección R02-R02

El productor A10 admite informes sin `analytical_cycle`. Se verifica siempre el sello nativo, el esquema y los pines originales. Solo se invoca `_tui_cycle` cuando el informe contiene el ciclo; las secciones no producidas se señalan `NOT_PRESENT_IN_SOURCE`. Un esquema que declara un ciclo ausente, o un ciclo rechazado por el validador nativo, sigue bloqueado. La aceptación anterior 11/11 se conserva como evidencia del intento revertido; se ejecutan únicamente las regresiones del consumidor modificado y las pruebas de variantes nuevas. Los diagnósticos de fallo indican etapa, vertical, tipo y ubicación de código, sin mensajes privados.
