# AL-06-0073 — Semántica cruzada y continuidad de generaciones

## Alcance

Incremento de desarrollo no promotor para el perfil nativo AL-06. Verifica las siete cargas de cada instantánea como un único conjunto y reconstruye la sucesión entre generaciones semánticas consecutivas.

La validación no acredita verdad técnica, vigencia física, autorización, despacho ni publicación numérica A9. Conserva `A6=ND`, `Rf_confirmado=None`, `dispatch_allowed=false` y `P8=NO-GO`.

## Cambios funcionales

- `native_analytical_semantics.py`: valida identidad y origen de objetos, manifiesto, referencias de proyección, configuración congelada, catálogo, intentos, recibos, contadores, objetivos, historia, ventana y controles.
- `native_analytical_contract.py`: ejecuta el validador antes de devolver un candidato y aplica la verificación de sucesor a la continuidad.
- `persistence/__init__.py`: durante una nueva publicación semántica y durante el replay del diario, reconstruye la generación semántica anterior desde su estado publicado y comprueba la sucesión antes de aceptar la generación nueva.
- `lab/tests/test_al06_native_semantic_lineage.py`: prueba las siete cargas, corrupción re-hasheada, intentos pendientes, continuidad de recibos, reutilización de generación y cambio de fuente.

## Invariantes verificados

1. Los siete roles tienen cobertura exacta por servicio y sus referencias coinciden con el manifiesto y los bytes resueltos.
2. La caracterización mantiene R0 y CN congelados, identidad de servicio, protocolo, casos, orden y referencias de control. Para DEV-09 se preservan las figuras 3.4–3.32 de los algoritmos A1–A10 y la figura 3.33 de fronteras de recuperación.
3. Los intentos del repositorio de evidencia se reconstruyen desde el diario nativo; sus identificadores, casos, protocolo, recibos y revisiones documentales no se aceptan por autodeclaración.
4. Los contadores se comparan exactamente con `counter_payload` y los recibos incorporados.
5. Los objetivos se reconstruyen desde las condiciones catalogadas; no se permite convertir `ND` en cumplimiento.
6. La historia se reconstruye desde intentos y recibos, ordenada por generación e identificador. No infiere cronología física.
7. La ventana utiliza `WINDOW_SIZE` y `EPSILON` de A8; sin trayectoria de riesgo acreditada, sus muestras y convergencia permanecen vacías/no acreditadas.
8. Los controles y presupuestos se vinculan con los casos; las guardas siguen `ND`, los controles no están listos y el presupuesto restante no concede permiso.
9. Entre generaciones, la caracterización es inmutable, los recibos son acumulativos, los contadores no decrecen y no aparecen muestras de riesgo confirmadas.

## Límites conservados

- `support_bytes_verified=false` y clasificación técnica `ND` mientras no exista admisión técnica suficiente.
- No se genera autorización monousuario ni se habilita el despacho físico.
- No se realizan operaciones SSH, FTP o SMB.
- No se acredita frescura externa, custodia independiente ni resistencia a pérdida de energía.
- No se cierra AL-06 ni AL-07 y no se declara terminada la integración A1–A10.

## Verificación preliminar en entorno de análisis

Python 3.13.5 (no es el entorno objetivo de Prometheus):

- `test_al06_native_semantic_lineage`: 5/5 PASS.
- `test_al06_native_semantics`: 26/26 PASS.
- `test_al06_native_consumers`: 16/16 PASS.
- `test_al06_native_risk_integration`: 14/14 PASS.
- `test_al06_semantic_publication`: 18/18 PASS.

Total preliminar: 79 pruebas PASS. La campaña `test_al06_read_lifecycle` no se declara PASS: una ejecución superó el límite temporal de esta sesión de análisis. Debe ejecutarse en Prometheus con Python 3.14.7 y el entorno fijado por el proyecto.

## Criterio de estado

`DEV08_SEMANTIC_LINEAGE=IMPLEMENTED_PENDING_PROMETHEUS`

Este estado acredita únicamente la implementación y las pruebas preliminares enumeradas. Los criterios globales DEV-08 siguen pendientes hasta completar las pruebas objetivo, recuperación, regresión, trazabilidad y aceptación del lote.
