# R189-F4 — Agente externo y staging durable de fuentes candidatas

> Vigencia: la descripcion original se conserva como
> documentacion historica V1. La entrega E2 introduce una
> generacion V2 separada, sin migracion de artefactos R163.

## Contrato vigente E2 — Coexistencia R163/R189

R189-F4 V2 utiliza espacios de persistencia distintos de los
candidatos historicos R163.

- Fuente de construccion: `feat/r189-f4-coexistence-v2`.
- Instalacion: `/opt/ardrec/r189-f4-agent-v2`.
- Candidato B4: `/var/lib/ardrec/r189-b4-source-candidate-v2`.
- Candidato B9: `/var/lib/ardrec/r189-b9-source-candidate-v2`.
- Estado durable: `/var/lib/ardrec/r189-f4-stage-state-v2`.

Se versionan el bundle, la autoridad F3, el journal, los
manifiestos candidatos y el recibo terminal.

La construccion obtiene los blobs desde el commit fijado.
Verifica firma, rama, HEAD, TREE y limpieza del checkout.
Los cambios concurrentes detectados invalidan la recopilacion.

El preflight revisa el espacio de persistencia sin escribir
y rechaza candidatos, pendientes y recibos sin journal.
El staging revalida la condicion antes de crear estado y
dentro del bloqueo exclusivo.

La lectura documental de bundles V1 permanece disponible.
Esto no equivale a migrar su autoridad, journal o recibo a V2.
El bootstrap y el agente V2 requieren el esquema V2.

### Regresiones

El inventario R189 comprende 147 metodos de prueba.

- Modo host: 147 pruebas, incluida la identidad real
  del interprete y el ciclo F3 asociado.
- Modo portable: 145 pruebas, con dos comprobaciones
  fisicas identificadas y reservadas al host.
- El ciclo portable F3 sustituye exclusivamente
  la identidad del interprete por una fixture de prueba.
- Ningun modo concede autoridad operacional.

Ejecutar desde el checkout:

```zsh
PYTHONPATH=src:lab/tests python3 -B scripts/verificar_regresiones_r189.py --mode host
PYTHONPATH=src:lab/tests python3 -B scripts/verificar_regresiones_r189.py --mode portable
```

La aceptacion efectiva del agente externo, el staging real
V2 y su recibo terminal permanecen pendientes hasta contar
con resultados verificables del host.

P7 permanece DRAFT_NOT_FROZEN. P8 permanece NO-GO.

### Contrato historico V1


## Estado y alcance

R189-F4 implementa el bundle reproducible del agente root, la validación directa de F2/F3, el journal durable de cuatro fases y la publicación de dos fuentes candidatas en cuarentena. El agente se instala fuera del checkout en `/opt/ardrec/r189-f4-agent-v1`. La ejecución privilegiada desde el checkout está prohibida.

La operación autorizada se limita a `STAGE_B4_B9_SOURCE_CANDIDATES` en `DEV`. Los archivos B4/B9 se copian como fuentes candidatas y se verifican por lectura posterior. No se ejecutan. No se habilitan conexiones, FTP, VM, firewall, A6, A9 ni P8.

El staging modifica el sistema de archivos del host (`host_filesystem_mutation=true`) pero no altera el estado operacional o físico del laboratorio (`operational_state_change=false`). La restauración física R231/R123 no forma parte de esta transacción y se registra como no realizada/no aplicable.

## Bundle

`r189_f4_bundle.py` construye un ZIP determinista a partir de los blobs de `HEAD`, exige la rama `feat/ardrec-r189-continuidad`, una firma Git verificable y un árbol limpio, y fija los hashes B4/B9. El ZIP contiene el agente, los módulos runtime necesarios y las dos fuentes. Se genera además `bundle-manifest.json`, que F3 vincula a la autorización mediante SHA-256. El manifiesto declara un operador humano, sin autoridad independiente y con activación operacional deshabilitada.

## Instalación externa

`ardrec_p14_r189_f4_bootstrap.py` verifica el ZIP y lo instala una sola vez en `/opt`. No sobrescribe una instalación existente, no ejecuta el agente y no realiza staging. El agente exige Python `/usr/bin/python3.14` en modo aislado (`-I -B`), e impide ejecución desde el checkout. Todos los archivos instalados se verifican contra el manifiesto antes de importar el runtime.

## Autoridad y procedencia

El agente lee únicamente documentos públicos del almacén F3: `store.json`, `trust.json`, `authorization.json`, `f2-receipt.json`, `bundle-manifest.json` y la secuencia `revocation-NNNNNN.json`. No abre ni copia las claves privadas. Antes de cada fase revalida la firma Ed25519, el recibo F2, el bundle, el UID real del operador, GID real, boot ID, host, kernel, runtime root y cadena completa de revocación. La custodia de las claves sigue perteneciendo a un único operador humano.

## Journal y fases

El journal es un JSONL canónico, root-owned `0600`, append-only por el agente, con `fsync`, secuencia, SHA-256 encadenado, intento, autorización, bundle, HEAD/TREE, boot ID, UID, hash y secuencia de revocación, hash de la comprobación de autoridad y hash del recibo terminal. Las fases son: `BEFORE_JOURNAL`, `BEFORE_B4`, `BEFORE_B9`, `BEFORE_RECEIPT`. Un `flock` exclusivo impide staging concurrente.

La recuperación solo reconcilia el mismo intento y dentro de la ventana autorizada. Los directorios `pending-*` incompletos, las diferencias de contenido, los destinos preexistentes sin journal, los enlaces simbólicos, las cadenas alteradas, las discrepancias de intento y la revocación producen STOP. No se borran automáticamente los artefactos parciales. Un recibo terminal existente se verifica; nunca se reconstruye ni se vuelve a publicar.

## Destinos y persistencia

- Candidatos: `/var/lib/ardrec/r163-b4-source-candidate-v1` y `/var/lib/ardrec/r163-b9-source-candidate-v1`.
- Estado: `/var/lib/ardrec/r189-f4-stage-state-v1`.
- Journal: `journal.jsonl`.
- Recibo terminal: `receipt.json`.

Los directorios candidatos y de estado son root-owned `0700`; archivos `0600`; se exige el mismo filesystem para el staging atómico sin sobrescritura.

## CLI

Construcción de bundle (solo desde un `HEAD` firmado y limpio):

```zsh
python -m ardrec f4-bundle construir --root . --output /ruta/privada/R189-F4-ROOT-BUNDLE.zip --operator-uid UID --operator-id ID
python -m ardrec f4-bundle verificar --bundle /ruta/privada/R189-F4-ROOT-BUNDLE.zip
```

Bootstrap externo (instala; no ejecuta):

```zsh
sudo /usr/bin/python3.14 -I -B scripts/ardrec_p14_r189_f4_bootstrap.py --bundle /ruta/privada/R189-F4-ROOT-BUNDLE.zip --operator-uid UID
```

Agente externo (solo después de instalar y emitir autorización F3 para el mismo bundle):

```zsh
sudo /usr/bin/python3.14 -I -B /opt/ardrec/r189-f4-agent-v1/installer.py --preflight
sudo /usr/bin/python3.14 -I -B /opt/ardrec/r189-f4-agent-v1/installer.py --stage
sudo /usr/bin/python3.14 -I -B /opt/ardrec/r189-f4-agent-v1/installer.py --verify
```

`--verify` es de solo lectura y permite verificar el recibo terminal incluso si la autorización fue revocada después del commit. Reporta la revocación actual sin reabrir la operación.

## Límites de aceptación

Las pruebas unitarias cubren bundle, hashes, alcance, journal, cadena, orden, replays, receipt y bootstrap de forma sintética. No prueban la instalación root ni el sistema de archivos real. La aceptación de staging real requiere ejecutar el agente en Prometheus, revisar su recibo, reabrirlo con `--verify` y conservar el journal. La aceptación física de restauración R231/R123 sigue separada. P7 permanece `DRAFT_NOT_FROZEN`; P8 permanece `NO-GO`.
