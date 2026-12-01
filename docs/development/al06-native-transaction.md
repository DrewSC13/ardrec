# AL-06-0003 — Publicación semántica nativa / Native semantic publication

El modo explícito `native_semantics_v1` requiere una instantánea preinstalada y un conjunto de fuentes A1/A2 reconstruible, con huella esperada proporcionada por el investigador. Las fuentes se copian por sesión y se verifican con los productores de AL-06-0002. La configuración de un caso sin catálogo completo no se admite en este modo. La huella identifica las fuentes, no demuestra su validez física.

## Frontera de escritura

- `DurableStore.create(..., semantic_sources=..., expected_semantic_source_sha256=..., snapshot_sha256=...)`: comprueba las siete cargas antes de crear el almacén. No combina modos de inicialización.
- `preview_analytical_semantics(...)`: utiliza el reductor nativo para calcular una generación candidata sin modificar el diario ni el archivo. El consumidor puede instalar sus objetos en `AnalyticalArchive` por su pin.
- `publish_analytical_semantics(...)`: verifica los objetos instalados contra el estado candidato producido de nuevo; usa el mismo procedimiento transaccional que los modos históricos. El diario y la generación incluyen la versión y la identidad de las fuentes. El evento de custodia ya vincula el diario, la generación y la instantánea.
- `analytical_snapshot`: lee la instantánea publicada y la compara con el estado exacto que originó la publicación, no con las modificaciones pendientes de HEAD. Los contadores y las fases confirmadas se cotejan además con el estado corriente. Una reserva, informe o modificación local no promueve automáticamente datos analíticos.
- `open`: exige las mismas fuentes y pin, revalida las instantáneas históricas durante la reproducción y solo después permite recuperar un intento de publicación con custodia simulada. Una carga ausente, una fuente diferente o un modo incompatible bloquea el acceso.

No hay migración implícita de almacenes históricos a este modo ni degradación al modo exclusivo de contadores. Los formatos de los registros históricos no cambian. La trazabilidad conserva la huella E3.7 original y añade la huella revisada AL-06, sin reescribir registros históricos de ejecución.

## Alcance de la aceptación

Las 18 pruebas nuevas usan almacenes temporales, recibos sintéticos y ancla simulada. Se prueba inicialización, fuentes, vistas confirmadas, no-inicios, rechazo de objetos rehasheados, modo persistido, recuperación parcial y pérdida de acuse. No son ejecuciones de campaña ni pruebas de durabilidad ante pérdida eléctrica. Este perfil publica un estado estructural de siete cargas con incertidumbre explícita, no una acreditación de verdad técnica, vigencia física, RF operacional, convergencia o autorización de despacho. Los consumidores de A3–A8 que necesitan esas acreditaciones siguen pendientes. P8 NO-GO.
