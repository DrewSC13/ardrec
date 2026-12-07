# CII-AL07-0028: retained scoped review / revisión de alcance retenida

The existing AL04 `ClockArchive` now retains a distinct, content-addressed
historical scoped-review object. Its capture uses the AL07 typed-material,
local-child identity and signed-scope custody reviewers. Replay authenticates
retained signatures, reconstructs temporal ordering and cross-checks the exact
AL04 v2 receipt, native request/response ancestry and typed material. The
existing signed producer accepts a versioned scoped receipt set and A10 replays
it on the same native copy. Historical v1/v2 receipt sets remain unchanged.

The receipt records a retrospective observation of a local process; the scope
is review-only. This is not a pre-execution permit or a durable consumption
marker. Stored observations cannot prove that a historical kernel event
occurred. Signature replay cannot prove the current revocation head or root
trust. The reviewed local process is not proved to have produced the terminal
result. A6 technical classification, freshness and confirmed risk remain ND;
there is no native numeric publication, new dispatch, P8 admission, pilot or
experimental evidence. Repeated authorization identifiers are denied within a
single scoped receipt set, not across independent stores or invocations.

La revisión se conserva en el archivo existente, no en un almacén paralelo.
El ensayo integrado emplea una conciliación local Rust y un proceso benigno
`/usr/bin/sleep`, con catálogo sustituido únicamente en la fixture y claves
Ed25519 efímeras. No se ejecuta ningún caso de infraestructura. La aceptación
física y la autoridad operacional efectiva siguen pendientes.
