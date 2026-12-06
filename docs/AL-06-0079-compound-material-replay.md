# AL-06-0079 — Reproducción compuesta de material / Compound material replay

## Español

La revisión compuesta A6 de soportes y parámetros reutiliza una misma fuente
nativa reproducida. El productor recupera el diario de forma independiente al
inicio y al final; verifica dos veces los inventarios de contenido y compara
los informes de soportes mediante JSON canónico. El productor público de
soportes conserva su reproducción independiente anterior y posterior.
El evaluador interno no es una interfaz de autenticación de fuentes.

La ruta exitosa de `native_receipt_material.build` pasa de seis recuperaciones
completas de procedencia a dos. No se omiten las lecturas de material, los
límites, los controles de permisos ni la comparación de los informes. Una
alteración de la fuente o del contenido impide devolver el informe. Un rechazo
estructurado de contenido exige la reproducción independiente de procedencia.
Los esquemas y huellas de informes válidos permanecen compatibles; no se
incorpora caché persistente ni se modifica el diario.

Alcance: pruebas de desarrollo con expedientes locales sintéticos. No se
acreditan verdad técnica, frescura física, contribución confirmada, despacho
ni aceptación funcional integral. AL-06/AL-07 siguen abiertos; P8=NO-GO.

## English

The compound A6 support and parameter review uses one replayed native source
and independently replays it after all material reads. Both content inventory
readbacks and canonical support report comparison remain. The public support
producer retains independent source replays before and after its own review.
The internal evaluator is not a source authentication API.

Successful compound review requires two rather than six full provenance
recoveries. Material reads, limits, permissions and report equality remain.
Source or material drift denies the report; a bound content rejection requires
independent provenance replay. Existing report formats and hashes are retained.
No persistent cache or journal mutation is introduced. Local synthetic fixture
validation does not accredit technical truth, freshness, confirmed risk,
dispatch or integrated functional acceptance. AL-06/AL-07 remain open.
