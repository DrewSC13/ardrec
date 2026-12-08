# CII-AL07-0004 — Material congelado de conciliación / Frozen reconciliation material

ES: `FrozenReconciliation` conserva la política v1 y admite la versión explícita
`ardrec-al07-frozen-reconciliation-2`. La huella de la política se recibe de
custodia local confiable, no del par. La versión 2 exige `material_root` y dos
entradas `materials.profile` y `materials.parameters`, cada una con `reference`,
`sha256` y `byte_count`. Los nombres se derivan de la huella (`<sha256>.bin`);
la raíz y los archivos deben ser privados, sin enlaces simbólicos ni enlaces
físicos adicionales. Las referencias se ligan a la solicitud durable y, si son
`sha256:`, deben corresponder a los bytes exactos. Se reutiliza el lector de
soportes nativo, se comprueban identidad y metadatos en cada punto de la guarda,
y se rechaza sustitución aun por bytes idénticos. Un fallo material revoca la
guarda local. Se conserva la caducidad monotónica original.

El contrato solo vincula bytes retenidos: no interpreta esos bytes como un
perfil de ejecución válido, no demuestra que fueran usados físicamente ni
sustituye la autorización operativa, los relojes del ejecutor o la custodia
independiente. La política v1 no adquiere esta garantía. No se amplía la
conciliación histórica ni se autoriza un nuevo intento, P7, P8, piloto o EXP.
Las pruebas utilizan archivos sintéticos privados, diarios temporales y, en la
integración, el trabajador de conciliación Rust ya existente. No contactan
servicios SSH/FTP/SMB. AL04/AL06/AL07 y DEV08–11 permanecen abiertos.

EN: The explicit v2 reconciliation policy binds retained profile and parameter
bytes and rechecks private directory and file identities at every existing
checkpoint. A material failure revokes the local guard; validity is not
extended. V1 remains compatible. This is documentary integrity, not runtime
profile authorization, independent freshness, physical origin, dispatch, risk
publication or experimental acceptance.
