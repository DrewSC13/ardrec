# R389 — Vinculación prospectiva de sesiones DEV / Prospective DEV session binding

Preparación y admisión material sin despacho. `python -m ardrec dev session-binding`
lee R387 mediante su pin externo y selecciona exclusivamente las tres unidades
individualizadas DEV 01. El plan crea identificadores nuevos y distintos de
campaña, sesión e intento prospectivo. No es una reserva A5, una autorización
operacional, una configuración P7 ni una observación efectiva. El archivo privado
`campaign-plan.json` se escribe exclusivamente en un directorio vacío y se
reconstruye determinísticamente a partir de R387 y de los identificadores sellados.

El consumidor de una captura futura exige un pin externo del plan y otro del
recibo. El recibo asocia exactamente unidad, protocolo, campaña, sesión e intento
con los cinco soportes originales: `identity-before.json`, `parameters.json`,
`identity-after.json`, `effective-config.bin` y `fixture-read.bin`. Los tres documentos JSON deben ser
canónicos; las identidades declaradas antes y después deben corresponder a la
identidad almacenada esperada, y el identificador de arranque declarado debe
coincidir con el de los parámetros. Los bytes de la configuración deben coincidir con su pin declarado; los bytes
del recurso sintético deben coincidir además con su pin prospectivo en el plan, y todos los soportes son no vacíos, acotados y distintos. El módulo no genera
recibos de captura, no arranca invitados y no interpreta los bytes como una
condición técnica de familia. Una coincidencia documental no acredita origen
físico ni parámetros efectivos: el guard nativo A1 continúa FALSO, A6 ND,
Rf NULL, A9 NOT_PUBLISHED y P8 NO-GO. El productor prospectivo real, su reserva A5,
la identificación efectiva y el enlace a los contratos nativos de evidencia
siguen pendientes. No se reutilizan overlays funcionales históricos.

English: prepare three fresh prospective DEV session identifiers from the pinned
R387 individualized inventory; verify a future capture against the exact plan,
receipt and original support bytes. The consumer is not a producer, dispatcher,
physical attestation, native A5 reservation or evidence accreditation. No risk
or operational state changes. Synthetic unit tests exercise the data contract.
