# CII-AL07-0025 — Identidad local del cliente / Local client identity

`LocalClientBinding` observes only an already existing direct child, with an
original pidfd retained by its supervisor. It duplicates that descriptor, verifies
live PID identity, local user/group, zero inherited/permitted/effective/ambient
capabilities, matching namespaces, boot ID and start ticks. The executable is
read through `/proc/<pid>/exe`; the open inode, path, metadata and SHA-256 must
match the expected file. Observation is bounded by an explicit monotonic window
of at most 60 s. Changes, expiry, or refusal revoke the local binding.

`frozen_case_material.review_live_client` replays the existing typed material
review against its exact independent digest between two live observations.
The running image must match the historical slot's executable path and the
retained executable digest. This result is not an A6 fact, authorization or
proof of continuous identity; it contains the exact request, profile, material
and observation pins. It does not start tools, open sockets, acquire privileges,
or publish numeric risk. A local kernel observation cannot prove the remote
service's identity, tool command semantics, start/finish or physical freshness.
The supervisor must own the pidfd; same-UID hostile code remains outside the
trust claim. No historical schemas or gate decisions are changed.

Las pruebas usan un hijo benigno de `/usr/bin/sleep`, nunca SSH, FTP o SMB.
Una prueba positiva de integración sustituye el catálogo únicamente en la
fixture; el catálogo real rechaza ese binario. La comprobación se limita a
identidad de imagen observada, no a memoria cargada, ausencia de ejecuciones
intermedias ni procedencia física. P8 permanece NO-GO.
