# R391 — Captura prospectiva DEV / Prospective DEV capture

R391 continúa el plan de tres sesiones preparado en R389; no inicia una
campaña distinta. Requiere autorización explícita de esa campaña y los pins
externos de plan, identidad almacenada, modelo R390 y binario verificador.

El productor usa únicamente la cadena individualizada, no el overlay
funcional histórico. Extrae el literal GUEST de dos productores R381-D/E
fijados por SHA-256 mediante AST; nunca importa sus aplicadores en el host.
Valida los anclajes de código antes de reservar la campaña. El adaptador
sustituye el recurso sintético por el de la sesión, retiene identidad antes y
después de la lectura, el archivo de configuración pasado al daemon y los bytes
descargados, con parámetros y boot ID vinculados. El archivo de configuración
no acredita por sí solo la política efectiva resuelta. El recibo original
conserva las verificaciones específicas de protocolo realizadas por el productor.

Prepara tres overlays nuevos; QEMU se inicia pausado, sin NIC, con revisión
PCI antes de continuar. Solo un invitado activo a la vez. La reserva exclusiva
precede el inicio y no se reintenta si hay incertidumbre. Los servicios
históricos se mantienen inactivos y la operación de lectura es acotada al
fixture propio. La limpieza y el apagado ordenado son obligatorios; una
interrupción forzada jamás se considera un éxito. Los nueve archivos de cadena
seleccionados se verifican antes y después; el resto no se utiliza.

Los soportes originales se recuperan con guestfish --ro tras detener QEMU;
R389 valida el contrato de sesión. Rust comprueba los cinco pares hash/tamaño
por protocolo mediante stdin acotado, sin rutas ni sockets. Los informes y
manifest de la campaña se guardan en un directorio privado; el replay requiere
pins externos, compara el contenido de los archivos y no arranca invitados
ni Rust. La vista presenta por separado R390 sintético y la captura DEV.

No se crea una reserva A5 operacional: el diario exclusivo de R391 se limita a
la adquisición DEV y debe integrarse a la autoridad nativa antes de admitir
casos reales. La condición DEV es la coincidencia del recurso propio con
material íntegro y cierre limpio; no equivale a una vulnerabilidad, a una
familia validada ni a evidencia A6 operacional. No se publican Rf o A9, no se
congela P7, no se habilita P8 y no se admiten pilotos ni unidades experimentales.

English: R391 binds the three already-prepared R389 sessions to fresh own-VM
read-only acquisitions. Pinned historical producer literals are adapted before
any VM start. Source images stay unchanged, no NIC is attached, and an exclusive
DEV reservation prevents replaying physical effects. The five original supports
per session are verified by native R389 and a fixed bounded Rust digest worker.
The manifest-pinned replay never starts a guest. R390 model values remain
synthetic and separate. No operational A5/A6/A9 or experimental admission.

## R391-R02 — cierre parcial / partial recovery

El recibo del invitado se valida antes de extraer soportes. Un fallo no
se transforma en evidencia ni se reintenta. La recuperación conserva el
resultado individual SSH/FTP con replay y pins externos y el recibo SMB
fallido, con su sello interno únicamente. Los registros de apagado y
preservación se conservan como registros; no se vuelve a iniciar QEMU.
No se publica una generación A9 ni se habilita A5 operacional.

Validate guest receipts before extracting supports. Partial recovery
never retries, creates evidence from missing bytes, or publishes an
operational state. A failed session stays distinct from verified DEV
reads. Original campaign and delivery artifacts remain unchanged.
