# E3 - Persistencia semantica / Semantic persistence

## Espanol

E3 conserva las siete cargas analiticas del modelo R358.

Reutiliza R279, R280, R358, el resolutor de referencias,
el archivo analitico nativo y los nucleos matematicos existentes.

La historia y la ventana matematica persistidas corresponden
a la trayectoria reconstruida desde las fuentes.

La recuperacion compara las proyecciones y las siete cargas
con su reconstruccion semantica.

Los formatos historicos permanecen intactos.

El recibo esperado debe estar identificado por el llamador.
La integridad de un recibo no acredita frescura operacional.

Este incremento no habilita el ejecutor, no confirma evidencia
tecnica ni publica generaciones operacionales.

AL-06 y AL-07 permanecen abiertos hasta completar sus
obligaciones funcionales y las comprobaciones correspondientes.

P7: DRAFT_NOT_FROZEN.
P8: NO-GO.
A6: ND.
A9 operacional: no publicada.
Rf confirmado: ausente.

## English

E3 preserves all seven analytical loads of the R358 review.

It reuses existing revision, projection, reference-resolution,
archive and mathematical components.

Recovery compares persisted projections and payloads against
their source-derived reconstruction.

Historical formats remain unchanged.

The expected receipt must be identified by the caller.
Receipt integrity alone does not establish operational freshness.

No executor authority, technical evidence accreditation,
operational publication or confirmed risk is established.

AL-06 and AL-07 remain open pending full functional acceptance.

## Recuperacion interrumpida / Interrupted recovery

planned_receipt calcula las identidades esperadas antes
de iniciar las escrituras.

resume exige la huella del recibo esperado y las fuentes
originales. Las generaciones instaladas se verifican
mediante el archivo nativo; las ausentes se reconstruyen.

Los restos pendientes no se promueven ni se eliminan.
No se selecciona automaticamente la ultima generacion.

La reanudacion requiere un archivo existente e inicializado.
Una interrupcion durante la inicializacion del propio archivo
requiere revision separada.

The planned receipt is not proof of completed persistence.

Explicit resume verifies installed snapshots and reconstructs
missing ones from the original sources.

The caller must retain the expected receipt independently.
Operational freshness and global publication remain outside
this contract.

No operational authority is granted.

P8 remains NO-GO.
