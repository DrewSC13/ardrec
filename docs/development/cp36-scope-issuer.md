# CP36 — Emisión documental C7/C12 / documentary issuance

CII-DEV-0087-C implements the missing signing producer; it does not grant
runtime authority. Existing C7 (`review_signed`) and C12 (`verify`) remain
unchanged. `live_issuer` binds the existing 0081 encrypted custody and actual
signed clean checkout to the existing prepared native HEAD. Only explicit
runtime invocation prompts on the local TTY. No private key is generated or
exported; passphrase is passed through an anonymous pipe, not a file, environment,
argument or journal. Python does not guarantee memory zeroization.

El coordinador futuro usa `with live_issuer(...) as issuer`, `approval()` una
vez, `issue(root, protocol, approval)` cuando el caso esté listo, `current(root,
protocol, expected_head)` para comprobar la vigencia y `advance(..., revoke=True)`
para revocación terminal. `advance` sin revocar renueva la declaración por un
máximo de 30 segundos, dentro del alcance firmado de máximo 600 segundos. Cada
nueva revisión conserva la cadena previa, enlazada a un HEAD suministrado por
el consumidor, que debe custodiarlo independientemente. No hay retry automático
ni sustitución de un directorio incompleto. La expiración impide el uso actual.
La cadena local no es un reloj confiable, un contador antirrollback independiente
ni una prueba de aislamiento. Una firma de C7 no concede A3, A5 ni presupuesto.

The 0087-C installation deliberately does not issue short-lived documents on a
dirty tree or before operational prerequisites are available. Tests use disposable
encrypted keys and the real OpenSSL Ed25519 operations with the native C7/C12
verifiers. No real scope, revocation, packet, VM start, attempt or A9 publication
is claimed. Runtime integration, trust provenance, and a legitimate containment
policy transition remain required before a protected observation.
