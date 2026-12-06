# AL-06-0095 — Propuesta numérica A9 desde el productor AL-07

## Alcance y mandato

Se aplica el reordenamiento autorizado del ciclo I, exclusivamente para contratos informáticos. No se modifica la autoridad operacional, no se realiza ninguna ejecución física, no se instala un nuevo perfil de persistencia ni se cambia HEAD. P8 sigue en NO-GO.

## Contrato de transición

`al07_assessment_contract.prepare_numeric_transition` reproduce la evaluación derivada y firmada de AL-06-0094, exige la huella externa del informe y reabre la sesión nativa mediante los pines originales de HEAD, instantánea y configuración. El consumidor bloqueado reconstruye las siete cargas. La propuesta coteja identidad, estado, generación, inventario y los siete pines de rol por servicio. Reproduce la caracterización ordinal y el modelo exacto; valida las magnitudes con `AnalysisValues` y las desigualdades e identidad de Rf. Las magnitudes candidatas quedan serializadas con el mismo contrato racional que la proyección nativa, pero separadas de ella. La proyección publicada y sus referencias se conservan intactas. Una cobertura incompleta no se convierte en cero. Una huella local recalculada no sustituye el replay del informe derivado, firmas y fuentes.

Se identifican servicios con punto matemático completo y se registran bloqueos de publicación: procedencia, vigencia, clasificación y perfil sucesor técnico aún no disponibles; controles no acreditados, intentos sin conciliar, cambios no publicados, invocación no activa y estados terminales cuando correspondan. No se emite una proyección nueva con referencias de evidencia antiguas, no se agrega muestra confirmada a la ventana, no se produce transición de fase. `verify_numeric_transition` exige reproducción desde los insumos originales y el pin externo. La ruta histórica `native_semantics_v1` se mantiene sin cambios.

## Pruebas y límites

Se comprueba el contrato interno con consumidores de diarios temporales reales y entradas explícitas de prueba en la frontera de firma; además se integra con el productor SSH firmado y los bytes originales de la fixture existente. No se considera que los vectores de prueba acrediten evidencia técnica. La prueba de integración ejecuta el verificador de firma y productor original y abre el diario para preparar la propuesta; las pruebas unitarias ejercitan el pin externo y la reproducción de la API pública. Se conservan las pruebas históricas. Este contrato no es el perfil semántico sucesor ni una publicación numérica confirmada; no declara DEV-08/09 ni AL-07 cerrados. La disponibilidad de una raíz acreditada, la procedencia y vigencia físicas, la reconstrucción técnica de las siete cargas y su publicación numérica atómica siguen pendientes.
