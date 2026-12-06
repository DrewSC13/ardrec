# AL-06-0086 — Complete retained A4 inventory and A5 recovery / Inventario A4 y recuperación A5

## ES

El recorrido nativo integrado utiliza el inventario completo de casos congelados y no una lista vacía para obtener la abstención A4. El selector conserva cada identidad, fase, presupuesto y motivo de exclusión. En el modo retenido, la prioridad no evaluada permanece ND; el orden de controles no representa la precedencia operacional de los casos, que también permanece ND cuando falta su fuente específica. No se admite un valor supuesto, ni se utiliza el selector para conceder autorización. El contrato matemático anterior conserva su formato y funcionamiento.

A5 reconstruye la clasificación de recuperación desde el estado original validado del diario, cotejando su huella, identidad, generación, intento pendiente y candidato no publicado. Distingue reconciliación necesaria, resultado pendiente de incorporación, publicación pendiente e invocación finalizada. Un resultado no incorporado no aumenta los contadores confirmados; ningún intento pendiente puede repetirse mediante esta consulta. Se conserva la consulta ordinaria y se versiona el informe integrado ampliado. La clasificación se ejecuta sobre una copia privada; no reserva, concilia externamente, incorpora, publica ni realiza despacho. Se mantiene P8 NO-GO y AL-06/AL-07 abiertos. No equivale a aceptación funcional integral de A1–A10.

## EN

The retained integrated path passes the entire frozen case inventory into A4, preserving each exclusion and budget instead of fabricating an empty candidate set. Unknown priority and case precedence remain unknown; control ordering is not operational case precedence. The existing mathematical selection contract is unchanged. A5 binds the recovery classification to the independently replayed journal state, pending attempt and unpublished candidate. The versioned integrated report never grants authority, reserves attempts, repeats them, performs external reconciliation, incorporates results, publishes a generation or dispatches. Ordinary queries remain compatible. Operational acceptance is pending.
