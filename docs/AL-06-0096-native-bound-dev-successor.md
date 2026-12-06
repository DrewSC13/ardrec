# AL-06-0096 — Sucesor semántico numérico DEV vinculado al origen nativo

## Contrato

El reordenamiento autorizado comprende contratos informáticos, no ejecución física. `archive_numeric_successor` utiliza el productor derivado y firmado de AL-06-0094, el plan numérico de AL-06-0095 y la instantánea original recuperada bajo las huellas nativas. Se construye una instantánea conjunta para todos los servicios con las siete cargas versionadas `ardrec-al07-dev-successor-role-2`. Cada carga conserva el objeto nativo completo y su huella; añade únicamente información candidata del rol correspondiente. Se recomputa el plan exacto antes de construir las cargas. Los R0 y CN originales se conservan; la magnitud candidata completa se serializa en el contrato racional existente, ND se conserva para cobertura incompleta. No se añaden inicios físicos ni muestras confirmadas. No se promueve cumplimiento técnico, control, convergencia ni fase.

La identidad del sucesor pertenece a un espacio DEV separado derivado determinísticamente de la huella del plan. Su proyección numérica no puede alinearse con el registro/ejecución nativos. Su generación es una etiqueta candidata, no una generación nativa publicada. El perfil `native_semantics_v1` y su replay permanecen intactos. La recuperación exige la huella externa del marcador, reproduce las fuentes originales y coteja todas las cargas y proyecciones. Se usa la transacción de archivo existente: instantánea completa, lectura de comprobación, segundo replay y marcador atómico. Se rechazan destinos solapados con el diario, archivo o material original, y destinos con HEAD. No se realiza escritura sobre HEAD, ni se instala una raíz de confianza, ni se introduce un coordinador paralelo.

## Validación

Las pruebas unitarias usan una sesión temporal nativa y una evaluación de fixture claramente delimitada. Comprueban las siete cargas, aislamiento de identidad, punto 7/12, ND, fuentes cruzadas, alteración del cálculo, destinos, idempotencia, corrupción, deriva y pérdida de acuse. La integración SSH utiliza el productor y las firmas reales de la fixture histórica; tras la evaluación firmada completa reutiliza su resultado para evitar repetir la parte costosa, manteniendo la reproducción nativa y la transacción de archivo. La API de producción vuelve a ejecutar el productor firmado en cada replay. No se afirma que el doble replay integral del productor haya sido probado por esta fixture.

## Límites

El sucesor DEV es un ensayo informático de reconstrucción semántica y persistencia numérica. No es el perfil nativo técnico acreditado ni la publicación del HEAD operacional; el marcador no demuestra procedencia física. Se conserva P8=NO-GO, DEV-08/09=OPEN y AL-07=OPEN. La procedencia acreditada, el perfil técnico nativo sucesor, la publicación numérica condicionada y la aceptación funcional integral siguen pendientes. No hay autorización para push, PR, merge ni ejecución física.
