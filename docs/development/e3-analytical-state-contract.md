# E3.6 — Vinculación semántica del estado analítico

## Alcance

E3.6 conecta la caracterización nativa E3.5 y la cadena documental E3.4
con las siete cargas persistidas por `complete_analytical_review`.
Reutiliza R279 para las revisiones matemáticas, R358 para la trayectoria
y R277 para la ventana de convergencia. No sustituye sus fórmulas.

## Vinculación por carga

1. `characterization`: ordinales, R0 y criticidad congelada E3.5.
2. `evidence_repository`: condiciones y recibos E3.4, conservando ND.
3. `execution_counters`: inicios históricos incorporados y recibos enlazados,
   separados de las nuevas ejecuciones de la revisión.
4. `objective_status`: objetivos E3.5 y estado técnico ND.
5. `history`: referencias de recibos nativos separadas de eventos matemáticos.
6. `convergence_window`: ventana matemática R358 y sus invalidadores nativos.
7. `pending_controls`: controles E3.5 y guardas E3.4, sin despacho.

## Reglas

- Cada archivo corresponde a un único servicio–escenario y a una trayectoria
  de generaciones del mismo servicio.
- La línea base del modelo debe coincidir exactamente con los seis ordinales
  de la caracterización nativa.
- Las revisiones matemáticas son `SYNTHETIC_MATHEMATICAL_ONLY`. Sus condiciones
  deben existir tanto en los objetivos E3.5 como en la cadena E3.4.
- Una revisión matemática no es evidencia técnica admitida.
- La clasificación nativa, la contribución confirmada y Rf confirmado permanecen ND.
- Los contadores distinguen inicios históricos incorporados, intentos
  documentales enlazados y nuevas ejecuciones de la revisión.
- Los eventos documentales no se convierten en muestras numéricas de convergencia.
- Se conservan racionales exactos y la ventana de tres variaciones de R277.
  La tesis establece epsilon = 1/1000 y una rejilla principal de 1/576:
  la estabilidad numérica no demuestra suficiencia técnica.
- El archivo recupera por recibo y huellas explícitas; no elige una generación
  autorizada ni publica A9.

## Límites

E3.6 no cierra AL-06 ni AL-07. No acredita custodia externa de frescura,
origen físico, identidad confiable del ejecutor, suficiencia técnica,
autoridad operacional, A6, A9, P7, P8 ni unidades experimentales.
No inicia servicios, VM, sockets, pruebas de penetración ni despacho.
