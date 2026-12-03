# AL-06-0039 — Conciliación de identidad retenida / Retained identity reconciliation

El resolvedor admite copias históricas del mismo documento R387 exclusivamente cuando cada sello coincide con el pin independiente del plan R389, los objetos canónicos son idénticos y la preparación existente se reproduce. Se conservan bytes y hashes originales; las copias canónicas se generan fuera de las fuentes. El lector A10 sigue exigiendo JSON canónico y no se modifica la autoridad monousuario.

Las comprobaciones QCOW2 son de metadatos y hashes de imágenes originales, no arranques, pruebas de protocolos o validación efectiva de configuración. A6 ND, Rf no confirmado, P8 NO-GO. No se crean reservas físicas ni se acredita frescura.

Historical serialization variants may be reconciled only after exact semantic pin verification and existing R389 validation. The strict A10 reader and dispatch boundaries remain unchanged.
