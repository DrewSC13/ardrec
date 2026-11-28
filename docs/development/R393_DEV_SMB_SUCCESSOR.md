# R393 — Nueva sesión SMB DEV / Distinct SMB DEV session

El intento original de R391 permanece fallido y cerrado sin reintento. R392 identificó `socket` como dependencia ausente. R393 requiere autorización expresa para una nueva sesión SMB, con nuevos identificadores de campaña, sesión e intento y una capa QCOW2 independiente. La fábrica R389 emite un plan de tres filas por contrato, pero únicamente la fila SMB se reserva y ejecuta. Las filas SSH y FTP del nuevo plan no se utilizan.

Se reutilizan las guardas y adquisición fija R391: imágenes fijadas, QEMU sin NIC, comprobación PCI antes de continuar, lectura autenticada del recurso propio, apagado ordenado, conservación de cinco soportes, validación Python/Rust y replay sin arranque. No se reejecutan los dos protocolos aprobados. El binario Rust anterior se verifica por su pin externo y no se recompila. El directorio de sucesión es único para el plan original, incluso si la adquisición falla. No se vuelve a lanzar automáticamente.

El informe conserva el intento fallido y distingue las tres revisiones exitosas de campañas distintas. Ocho declaraciones de configuración SMB se revisan de forma conservadora; no certifican por sí mismas una política efectiva independiente ni una vulnerabilidad. A6 operacional ND, Rf confirmado NULL, A9 NOT_PUBLISHED, P8 NO-GO. No hay pilotos formales ni observaciones definitivas.

## English

The original R391 SMB attempt stays failed and closed without retry. R393 accepts a distinct explicit authorization for one new own-VM SMB read-only DEV session, new identifiers and a fresh overlay. The existing R389 plan factory retains its three-row schema; only the SMB row is reserved and executed. Original SSH/FTP captures and the failed receipt remain unchanged. Reuses pinned R391 producer, isolation checks, Rust support digest worker, and read-only replay. The consolidated report is a cross-campaign DEV record, not operational evidence, confirmed risk, or an experimental observation. No push, PR or remote CI is performed during local delivery.
