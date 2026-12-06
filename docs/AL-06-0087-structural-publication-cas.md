# AL-06-0087 — CAS y recuperación de publicación estructural / Structural publication CAS and recovery

## Español

Las rutas existentes de publicación revisada de preparación y de resultado utilizan el HEAD exacto de la revisión como condición de comparación antes de la publicación. El número de generación no basta: un evento pendiente puede modificar el diario sin incrementar la generación. La API histórica conserva su compatibilidad; el argumento `expected_head` es obligatorio en las dos rutas revisadas, no en los llamadores históricos.

`DurableStore.recover_structural_publication` reconstruye el acuse de la última publicación semántica desde el diario nativo y su generación anterior. Exige la huella externa del HEAD anterior, generación, referencia, evento, instantánea y fuente. Comprueba el extremo del diario y la identidad del predecesor, reconstruye el HEAD anterior y vuelve a validar las proyecciones. No vuelve a publicar. Un evento posterior obliga a una revisión nueva. Tras perder el acuse, se debe reabrir la sesión y verificar las huellas originales; no se reintenta automáticamente la publicación.

Se conservan el esquema de persistencia y los recibos históricos. El acuse nuevo es estructural, con Rf confirmado ND, sin autorización, sin despacho y P8 NO-GO. El ensayo usa exclusivamente registros locales de prueba. No acredita vigencia física ni cierra DEV-08 o DEV-09.

## English

The existing reviewed preparation and result publication routes now compare the exact reviewed HEAD before publishing. Generation equality alone is insufficient when journal entries have changed. The historical API remains compatible through an optional `expected_head` parameter; the reviewed routes always supply it.

`DurableStore.recover_structural_publication` reconstructs a read-only receipt for the current semantic publication tip using the retained predecessor HEAD, generation, reference, event, snapshot and source pins. It checks the journal tip, reconstructs its predecessor HEAD and revalidates projections. It does not republish. A later journal event requires a new review. After an acknowledgement loss, reopen and check the original pins rather than retrying automatically.

The durable schema and historical receipts remain unchanged. The new receipt is structural only, with no confirmed numeric risk or operational authority. Tests use local fixtures only. Physical validity and overall DEV-08/DEV-09 acceptance remain pending.
