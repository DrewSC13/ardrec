# R423 — Sucesión prospectiva nativa / Native prospective succession

R410 genera una nueva huella R408 al agregar revisiones. R417 conserva su
comparación estricta por defecto; la excepción de linaje exige ambas
conciliaciones selladas, identidad y contexto inmutables, y revisiones previas
sin reemplazo. `documentary_successor` reconstruye ambos resultados mediante
R407/R408/R410 y reproduce la matriz con R395, sin inferir ordinales.

`python -m ardrec documental-sucesion --help` muestra los parámetros de fuentes
privadas fijadas. Sin destino, solo prepara el plan. La sucesión material requiere
162 ordinales candidatos, 54 puntos candidatos, SHA exacto del plan, una sesión
anterior sin observaciones y destino privado nuevo. La exportación y sesión nueva
se verifican por reproducción. No se modifica la sesión precedente ni se crea
un expediente nuevo sin cambios. Los soportes de línea base y DEV quedan
excluidos de futuras revisiones dinámicas. Un fallo conserva el expediente
incompleto, sin promoverlo como sucesor válido. No reutilizar datos de fixtures.

Los casos nativos prueban la huella cambiante R408, conservación de revisiones,
reproducción SQLite y un recorrido positivo y contradictorio de A7 documental.
La suficiencia de datos, autenticidad de hechos, independencia, A9 operacional,
P7 y P8 son requisitos separados. No hay despacho ni admisión experimental.
