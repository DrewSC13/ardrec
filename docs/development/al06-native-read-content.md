# AL-06-0028 — Extracción de contenido de lectura / Native read-content extraction

## Contract and scope

`native_family_material.build` now accepts a separate, versioned READ_PLAN.
The generic fixture contract remains unchanged. For SSH-T06, FTP-T06 and
SMB-T07 the input is the retained resource byte sequence, not a synthetic
role JSON envelope. The plan binds the documentary read role to an original
support reference declared in the native result. The existing receipt producer
recovers its content identity and the R361 descriptor validates the bytes;
SHA-256 and byte length are computed from those bytes, including binary data.
The plan binds separately supplied expected digest/size, the source, request,
condition, case and family. Neither a plan pin nor a hash proves prospectivity,
reference custody, physical origin or protocol transfer completion.

Direct and reconciled native receipts are replayed. A mismatch is not a valid
A6 negative; a match is not a valid A6 positive. Missing/legacy material stays
ND; corruption fails closed. Declared/effective parameter byte comparison is
reported separately; unequal bytes do not by themselves mean wrong application.
All required family roles stay technically ND, including FTP control/data
correlation. No independent digest record is fabricated. Existing R363 remains
available, without changing its reference/digest-record contract. R389 has
retained raw fixture-read.bin supports, but this change neither imports R389
captures into a native attempt nor asserts that they are native A5 evidence.

## Boundaries / Límites

Only three known-resource families (3/25) have this raw-content extractor.
No network tool is executed. The twelve tests use synthetic durable receipts
and real file bytes. There is no claim of SSH/FTP/SMB live execution, full
family-specific parsing, independently witnessed parameters, operational A6,
physical freshness, A7 confirmed values or A9 publication. AL04/06/07 OPEN;
P8 NO-GO. The new plan is a comparison contract, not an authorization.
