# CII-AL06-0003 — Recuperación de incorporación / Incorporation recovery

ES: La incorporación estructural A9I recupera el recibo exacto del último HEAD y
contrasta solicitud, informe terminal y resultado íntegro retenido. Para un
resultado conciliado se exige la respuesta terminal exacta del diario, no una
respuesta anterior ni una coincidencia por identificador de intento. Un no inicio
no incrementa el contador. El escritor existente utiliza esta lectura después de
publicar. La recuperación explícita de un acuse perdido no vuelve a publicar ni
consulta al ejecutor. Los sellos esperados provienen del llamador; no se acredita
que la revisión previa se haya ejecutado, ni origen físico, vigencia o Rf. No se
modifica la semántica histórica ni la autoridad de despacho. AL-04, AL-06, AL-07,
DEV-08/09/10/11 siguen abiertos; P8=NO-GO.

EN: A9I readback binds the latest native structural publication to the exact
retained request, terminal report and full result (or verified non-start).
Recovery never republishes or queries the executor. The original review is not
replayed by this API; the event label is not proof of review or physical origin.
Tests use declared local fixtures; no numerical promotion or dispatch occurs.
