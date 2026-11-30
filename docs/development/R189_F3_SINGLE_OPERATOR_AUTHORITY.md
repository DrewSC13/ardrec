# ARDREC R189-F3 — Autoridad prospectiva monousuario y revocación

> Vigencia: la descripcion inicial de este documento corresponde
> a R189-F3 V1. El contrato activo de la entrega E2 es V2,
> especificado en la seccion siguiente. V1 no concede alcance V2.

## Contrato vigente E2 — R189-F3 V2

El esquema firmado vigente es
`ARDREC-R189-F3-SINGLE-OPERATOR-AUTHORITY-v2`.

El nuevo almacen privado se ubica en `~/ardrec-lab/r189-f3-v2/authority`.

Los destinos firmados se limitan a:

- `r189-b4-source-candidate-v2`
- `r189-b9-source-candidate-v2`

Se exige un manifiesto F4 V2 vinculado al recibo F2 de la misma
revision. Los manifiestos V1 y los destinos R163 historicos
no autorizan staging V2.

La ventana de 60 segundos, el presupuesto de un intento,
la firma Ed25519, la revocacion monotona y la custodia
monousuario permanecen sin modificaciones.

Los documentos R163 de compatibilidad no sustituyen
la autorizacion R189 V2.

Los almacenes anteriores no se migran, sobrescriben
ni reinterpretan como autorizaciones V2.

### Contrato historico V1


## Propósito y límite

R189-F3 incorpora una autorización prospectiva firmada, de alcance exacto y un solo intento, vinculada a un recibo R189-F2. La entrega inicial autoriza exclusivamente la preparación DEV del staging de fuentes candidatas B4/B9 mediante la frontera R189-F4. No autoriza instalación operacional, ejecución de B4/B9, tráfico de red, arranque de máquinas virtuales, admisión A6, publicación A9, pilotaje ni recolección definitiva. P7 permanece `DRAFT_NOT_FROZEN` y P8 permanece `NO-GO`.

El principal humano sigue siendo único. Se generan dos pares Ed25519 distintos, uno para autorización y otro para revocación, pero ambos pertenecen a la custodia del mismo operador. La separación criptográfica no prueba independencia humana ni autoridad independiente.

## Vinculación de autorización

El esquema `ARDREC-R189-F3-SINGLE-OPERATOR-AUTHORITY-v1` vincula:

- `authorization_id`, `session` y `attempt_id` únicos;
- fase `DEV`, unidad `R189-F4-SOURCE-STAGE`, escenario y operación exactos;
- `operator_id`, UID, boot ID, HEAD y TREE del recibo F2;
- SHA-256 del recibo F2 y del manifiesto del bundle F4;
- huella del runtime Python del operador y del intérprete previsto para el agente root;
- ruta canónica `/usr/bin/python3.14` y SHA-256 del intérprete root previsto;
- huellas B4/B9 y del inventario de fuentes;
- destinos de staging, presupuesto de un intento y límites de tiempo/salida;
- ventana de autorización de 60 segundos;
- política R231: restauración autónoma de 45 segundos y ventana máxima de 60 segundos, sin afirmar que esta autorización de staging ejecute una modificación física;
- denegación explícita de instalación operacional, red, VM, automatización, A6 y A9.

El recibo F2 debe ser reciente (máximo 60 segundos), corresponder al mismo operador y al mismo HEAD/TREE del bundle F4. Por tanto, el recibo F2 anterior a los commits F3/F4 se conserva como evidencia histórica, pero no se reutiliza para autorizar un bundle posterior. Después de integrar el código F4 en la rama local se captura un nuevo recibo F2.

## Firma y custodia

`inicializar` genera dos claves Ed25519 con OpenSSL. La generación y la firma utilizan descriptores anónimos `memfd`; las claves privadas no se escriben en temporales ni se imprimen. Los originales privados se conservan únicamente en el almacén fuera del repositorio:

`/home/cicada/ardrec-lab/r189-f3/authority/`

El directorio exige modo `0700`; las claves, trust y metadatos exigen `0600`, propiedad del UID operador y un único enlace. La inicialización es exclusiva y nunca sobrescribe un almacén existente. Las claves no se incorporan a Git ni al paquete de distribución.

Se generan documentos de compatibilidad R163 firmados por los mismos dos pares. Esos documentos satisfacen el contrato histórico de la puerta de cuatro fases, pero no sustituyen ni amplían el alcance R189. La autorización R189, que incluye el recibo F2 y el intento, es la condición adicional obligatoria.

## Revocación y antirreutilización

Cada estado de revocación R189 incorpora secuencia monotónica, digest del estado anterior, digest de la autorización, identificadores de autorización/intento, vigencia breve y resultado `revoked`. La cadena se valida desde la secuencia 1; rechaza huecos, retrocesos, alteraciones, equivocation y cualquier resurrección posterior a una revocación terminal. El estado más reciente debe estar vigente para autorizar. Se permite refrescar un estado activo únicamente mientras la autorización siga dentro de su ventana; refrescar no amplía la autorización. La revocación puede registrarse aun después de expirar la autorización.

El control de consumo efectivo del intento se completa en F4 mediante un diario durable root-owned y una reserva exclusiva antes del staging. F3 fija `maximum_attempts=1`; F4 impide que el mismo intento produzca una segunda ejecución. Una interrupción incierta no se resuelve repitiendo la operación: se reconcilia el estado persistido y se conserva la incertidumbre cuando no exista evidencia suficiente.

## Interfaz CLI

Desde la raíz del repositorio:

```zsh
python -m ardrec autoridad capacidades
python -m ardrec autoridad inicializar --operator-id ID_OPERADOR
python -m ardrec autoridad autorizar-f4 --receipt RUTA --sha256 DIGEST --bundle-manifest MANIFIESTO
python -m ardrec autoridad verificar
python -m ardrec autoridad refrescar-revocacion
python -m ardrec autoridad revocar --reason-code MOTIVO
python -m ardrec autoridad exportar --output RUTA_PRIVADA
```

`autorizar-f4` requiere el manifiesto de bundle que generará F4 una vez fijado su commit. No debe ejecutarse antes de disponer de ese manifiesto y de un recibo F2 recién capturado para el mismo HEAD/TREE. `exportar` incluye recibo, manifiestos, trust, autorización y toda la cadena de revocación; nunca incluye claves privadas.

## Integración con R163-F4

R189-F3 produce el alcance firmado adicional y los documentos compatibles con R163. R189-F4 envuelve la puerta R163: antes de cada fase valida la identidad F2, la autorización R189 y la revocación vigente; después utiliza el staging transaccional histórico para crear candidatos identificados como `candidate_only`. Los manifiestos históricos B4/B9 que afirman instalación independiente no se modifican ni se reinterpretan como válidos para una custodia monousuario.

## No afirmaciones

El intérprete root se fija en `/usr/bin/python3.14`; no se acepta el alias simbólico `/usr/bin/python3`. Antes de emitir o verificar la autorización se comprueba que el ejecutable sea un archivo regular no enlazado, propiedad de root, no modificable por grupo/otros, ubicado en una cadena de directorios root-owned no modificable, y que su inode permanezca estable durante la lectura. Se calcula su SHA-256 desde un descriptor abierto con `O_NOFOLLOW` y se confirma que el mismo binario ejecuta Python 3.14 en modo aislado y sin bytecode. La ruta y la huella quedan vinculadas a la firma; una discrepancia invalida la autorización.

La firma acredita integridad criptográfica respecto de las claves públicas fijadas, no autenticación de la persona, independencia humana, procedencia externa de las claves ni autorización operacional. El staging de fuentes candidatas no equivale a instalación, activación, conectividad, evidencia física, restauración efectiva ni habilitación P8. Esas condiciones requieren lecturas y pruebas específicas de F4 en el host real.

## English summary

R189-F3 issues and verifies a narrowly scoped, one-shot DEV authorization bound to an F2 execution receipt, source identity, runtime, F4 bundle, unit, operation, limits and a short validity window. Separate Ed25519 authorization and revocation keys remain under one human operator's custody; they do not imply human independence. A monotonic, hash-linked revocation history prevents rollback and terminal-revocation resurrection. The signed scope authorizes candidate-source staging only: no live B4/B9 installation, network traffic, VM start, A6, A9, pilot or definitive experiment. Private keys remain outside Git with restrictive ownership and permissions.
