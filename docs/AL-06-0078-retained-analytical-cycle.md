# AL-06-0078 — Recorrido analítico retenido / Retained analytical cycle

## Español

Se integra una consulta de solo lectura en la CLI `consulta-nativa` existente
mediante `--ciclo-analitico`. Utiliza el mismo bundle, configuración, registro,
ejecución, HEAD, instantánea, fuentes y manifiesto de material. No existe un
segundo coordinador ni se modifica el formato de persistencia. Los modos de
consulta anteriores conservan su semántica y sus esquemas.

El recorrido evalúa las tablas A1 congeladas con el evaluador existente. No
se presume una correspondencia de los nombres de campos configurados con
hechos técnicos: los campos opcionales no vinculados permanecen ND y la
falta de un campo obligatorio se registra como impedimento. Las reglas
lógicas y sus controles se vinculan a la caracterización A2, pero una regla
verdadera no satisface un control técnico ni autoriza A3. El núcleo A4 recibe
el conjunto elegible vacío, sin sustituir prioridades desconocidas por cero.

Los contadores A5 se cotejan con la procedencia A6 por unidad, caso, intento,
solicitud, informe, evento y generación. Los manifiestos de soportes y
parámetros se vinculan a los recibos originales, distinguiendo material
presente, faltante, intento pendiente e inicio no acreditado. El material
verificado por contenido no acredita clasificación ni vigencia técnica.
La envolvente A7 y la parada A8 se vinculan a la proyección A9 recuperada y
se contrastan con la ventana histórica. No se confirma Rf ni se publica una
generación. Se conserva la separación entre línea base y muestra de
convergencia.

La opción permite consultar de forma no mutante expedientes retenidos con
conciliación pendiente, resultado sin incorporar, candidato estructural sin
publicar o invocación terminada. No reanuda ni aplica dichas acciones.
Si la recuperación de la copia cambia sus bytes, el control de inventario
rechaza la consulta. La consulta ordinaria conserva su rechazo histórico
cuando la recuperación exige revisión. El modo nuevo se limita a texto,
JSON y exportación privada existente.

Los ensayos usan fixtures locales de software, sin tráfico de red, y no
constituyen una aceptación operacional A1-A10. AL-06 y AL-07 siguen abiertos;
P7 no está congelado, P8 es NO-GO y no se admiten observaciones experimentales.

## English

The existing native CLI now supports an explicit read-only analytical cycle.
Frozen rule evaluation, conservative abstention through A4, native receipt
and material joins, the exact conditional envelope, A8 and recovered A9
history share the pinned retained identity. Pending actions are exposed but
never resumed. Unknown facts remain unknown, no technical classification or
risk is promoted, and the original inventory must remain unchanged. This is
software-level read-side integration, not operational or experimental
acceptance. Previous query formats and persistence are unchanged.
