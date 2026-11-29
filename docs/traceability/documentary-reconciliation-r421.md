# R421 — Conciliación documental / Documentary reconciliation

Conecta la consulta R420 con la sesión R415 existente, su reproducción R414 y el consumidor R416/A8. Usa apertura SQLite de solo lectura, sin creación de sesiones, append ni publicación. Se verifican el manifiesto y los bytes de los soportes de R410; se excluyen de las revisiones dinámicas. El conjunto histórico de exclusiones de SQLite se lee exclusivamente para reproducir la sesión fijada por el operador, sin atribuirle certificación externa. La integridad de bytes no acredita procedencia, independencia, suficiencia técnica ni validez científica; no se promueve A6, A9 ni P8. El informe R416 recibe una proyección identificada de bindings R420, no un artefacto R412 histórico. No existe una nueva agenda ejecutable.

Read-only joins bind R420 readiness, R415 replay, R414 documentary computation and the native R416/A8 consumer. Retained baseline support bytes are checked and excluded from dynamic reviews. Stored exclusions are replay context only, not independent accreditation. No new database, generation, evidence admission or operational state publication.

`python -m ardrec reconciliacion --material PRIVATE_R410_ROOT --manifest-sha256 PIN --transaction-sha256 PIN --session PRIVATE_R415_ROOT --session-sha256 PIN`
