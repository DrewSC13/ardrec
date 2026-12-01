# AL-06-0001 — Contrato semántico de revisión / Review semantics contract

Perfil `ARDREC-AL06-REVIEW-SEMANTICS-v1`, revisión E3.6 documental y matemática, no publicación operacional. Se mantienen los formatos binarios/JSON existentes. El registro de contratos tipados fija las siete cargas, su campo nativo, productor y origen (caracterización congelada en génesis; seis cargas dinámicas en generación de revisión actual). La generación nativa de los informes y la generación matemática son contextos distintos; nunca se equiparan por conveniencia. No se modifica la compatibilidad histórica del archivo.

El productor E3.6 vuelve a verificar caracterización y evidencia contra sus fuentes nativas fijadas; el ciclo integrado reproduce la trayectoria matemática. `validate_generation` compara los siete objetos canónicos con esa reproducción, valida identidad, versión, alcance, origen y los campos nativos exactos, y verifica invariantes cruzados: cobertura de casos, conteos, ND, recibos, historial, ventana y pendientes. El archivo recuperado se compara contra la reproducción completa antes de devolver una revisión. El hash correcto de un objeto alterado no sustituye su significado. `ND`, cero y ausencia son distintos. La comparación no convierte una fuente suministrada por el llamador en fuente autenticada.

| Carga | Productor existente | Consumidor en este incremento |
|---|---|---|
| characterization | e3_characterization_contract | E3.6 prepare/recover |
| evidence_repository | e3_evidence_chain | E3.6 prepare/recover |
| execution_counters | characterization + evidence chain | E3.6 prepare/recover |
| objective_status | e3_characterization_contract | E3.6 prepare/recover |
| history | evidence chain + integrated_analytical_cycle | E3.6 prepare/recover |
| convergence_window | integrated_analytical_cycle + evidence chain | E3.6 prepare/recover |
| pending_controls | characterization + evidence chain | E3.6 prepare/recover |

Las pruebas adversariales reconstruyen hashes y referencias de candidatos alterados. La ausencia, duplicación, cambio de orden, versión, identidad y carga antigua se rechazan. El archivo parcial sigue sujeto a las reglas de E3.6; no se infiere la generación más reciente. No se altera la política de contadores operacionales existente. La ventana de modelo conserva el cálculo de ordinary_closure (epsilon 1/1000, tres muestras, reinicios y exclusión de proyecciones equivalentes) sin convertirla en convergencia operacional.

Pendiente: perfil operacional positivo con evidencias técnicas admisibles, reglas de vigencia y causalidad de las siete cargas, productores nativos completos, publicación y replay en DurableStore, consumidores A1–A10, protección física de frescura y energía. AL-06 sigue OPEN. Ningún resultado simulado constituye observación experimental, verdad técnica, Rf confirmado o autorización. P8 NO-GO. Arquitectura monousuario; no se habilita un ejecutor ni se realiza actividad física.
