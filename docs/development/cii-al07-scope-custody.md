# CII-AL07-0027 — Custody readback of a scoped local review

The 0026 signed DEV scope remains review-only. `custody_snapshot` opens the private directory without following symlinks, accepts exactly two public documents and the complete bounded numbered revocation chain, checks owner, mode, link count, stable identities and exact independently supplied pins. The caller cannot omit an appended revocation by submitting a shorter list. All sources are reread around the existing `review_scoped_live_client` path, and its live process and time window are checked again. No keys are read or issued; no execution, native reservation, A6 admission or A9 publication is performed.

The snapshot is local and sampled. It cannot establish trust provisioning, exclusion of rollback of the entire directory and external anchor, continuous identity, durable consumption of an operational permit, or actual service execution. These remain explicit false flags. Historical 0026 review remains compatible.

## Aceptación

Cinco pruebas de custodia y dos pruebas integradas con hijo benigno: inventario exacto, revocación añadida, discontinuidad, metadatos y enlaces, sustitución de directorio, revisión conjunta y revocación durante la revisión. No se modifica el estado del laboratorio. P7 permanece borrador y P8 NO-GO.
