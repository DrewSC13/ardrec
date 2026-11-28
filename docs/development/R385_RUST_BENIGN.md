# R385 — Backend Rust benigno / Rust benign backend

`python -m ardrec dev rust-benign` usa un fixture fijo local, sin comandos
aportados por el usuario. Reutiliza el diario A5 `BenignPipeline`, la
reserva durable, el evento del líder y la verificación de artefactos.
El supervisor Rust P9 existente adopta un hijo propio que únicamente
emite dos cadenas fijas. El hijo no comienza hasta recibir la señal
fija del proceso Rust después del evento durable de Python. El supervisor
no certifica limpieza global ni aislamiento operacional. Su plazo de
3000 ms comienza al adoptar al hijo; el coordinador tiene otro límite
exterior de 10 s. La captura contiene exclusivamente la respuesta del
binario fijo, no una interfaz para ejecutar herramientas arbitrarias.

El pin del binario es local, no una identidad acreditada externamente.
El informe R384 es un ancla de continuidad, no entrada causal del nuevo
fixture. Se emplea un diario nuevo y separado. El modo de recuperación
exige el sello externo, verifica los artefactos y no inicia el proceso
Rust. Una ejecución incompleta queda incierta y no se reintenta.

English: this DEV-only vertical connects the existing durable Python A5
journal to a fixed Rust process supervised by the existing P9 module.
The child prints fixed strings, with no network or service actions.
The binary pin is local; it does not establish operational identity,
containment, global cleanup, or authority. Recovery does not execute the
worker. A6 remains ND, confirmed risk null, A9 unpublished and P8 NO-GO.
