# ARDREC — R189-F1. Contrato ejecutable del perfil monousuario

## Estado

**Implementación de contrato declarativo y verificación estructural.** No es una autorización, una atestación del host, una instalación privilegiada ni una habilitación operacional.

R189-F1 convierte en código la estructura de custodia definida por `R189_SINGLE_OPERATOR_V2`. El perfil representa a un único operador humano y seis funciones lógicas: RESEARCHER, DEVELOPER, ADMINISTRATOR, OPERATOR, ASSESSOR y CUSTODIAN. Las seis funciones quedan asignadas al mismo `operator_id` y `operator_uid`.

La separación lógica y la separación de privilegios son requisitos arquitectónicos. No prueban independencia humana. Tampoco se infiere independencia por utilizar claves criptográficas distintas.

## Archivos

- `src/ardrec/coordination/r189_single_operator_profile.py`: constructor determinista, serialización canónica, parser estricto, validador exacto y declaración de capacidades.
- `scripts/ardrec_p14_r189_f1_profile.py`: consulta `--capabilities` y generación de una declaración local `--current --operator-id ID`; solo lectura.
- `lab/tests/test_p14_r189_f1_single_operator_profile.py`: 44 pruebas de contrato, serialización, límites de autoridad, entradas inválidas y CLI.

## Contrato implementado

1. Un solo operador humano y un solo investigador.
2. Seis funciones lógicas, todas asignadas al mismo UID e identificador.
3. `source_head` y `source_tree` declarados explícitamente.
4. Identidad del operador y procedencia de fuente marcadas como no atestadas.
5. Boot ID y huella del runtime permanecen ausentes; no se afirma observación del host.
6. Los quince invariantes de R189 se declaran como requisitos, no como pruebas de que el runtime ya los satisface.
7. Se conservan las 54 unidades planificadas: FTP 18, SMB 18 y SSH 18.
8. La revisión interna documentada permanece como propuesta; el cambio metodológico no está aprobado.
9. Las seis fuentes históricas quedan referenciadas por las huellas declaradas en R189; sus contratos no se sustituyen.
10. Las banderas de autorización privilegiada, tráfico, arranque, admisión A6 y publicación A9 permanecen desactivadas.

## Uso

Desde la raíz del repositorio:

```zsh
PYTHONPATH=src python3 -B scripts/ardrec_p14_r189_f1_profile.py --capabilities | python3 -m json.tool | more
PYTHONPATH=src python3 -B scripts/ardrec_p14_r189_f1_profile.py --current --operator-id ID_OPERADOR | python3 -m json.tool | more
PYTHONPATH=src python3 -B -m unittest discover -s lab/tests -p 'test_p14_r189_f1_single_operator_profile.py' -v
```

`--current` lee `HEAD`, `HEAD^{tree}` y el UID efectivo. El `operator_id` es suministrado explícitamente. El resultado es una declaración local reproducible, no una atestación criptográfica ni una autorización. La consulta no escribe archivos.

## Límites de F1

- No genera ni lee claves privadas.
- No crea ni verifica firmas Ed25519.
- No valida autorización ni revocación.
- No verifica el boot ID ni la integridad del runtime.
- No ejecuta `sudo`, no escribe bajo `/etc`, `/opt` o `/var/lib`.
- No inicia máquinas virtuales, no abre sockets y no cambia firewall.
- No admite evidencia física, no confirma `Rf`, no publica A9.
- P7 continúa `DRAFT_NOT_FROZEN`; P8 continúa `NO-GO`.

## Continuidad

- **R189-F2:** captura y validación de identidad de ejecución actual (HEAD, TREE, UID, boot ID y huella del runtime), con lectura no privilegiada y límites de frescura.
- **R189-F3:** autorización y revocación firmadas para el perfil versionado, sin atribuir independencia humana.
- **R189-F4:** frontera de runtime privilegiado, procedencia inmutable, reserva durable y restauración verificable; no se habilita tráfico por el solo cierre de F1-F3.
- **R189-F5+:** integración progresiva con admisión A6, cálculo A7, publicación A9 y validación experimental, cada una con evidencia propia.

## English summary

R189-F1 implements an exact, deterministic, source-only single-human-operator profile. Six logical roles map to one human principal. It explicitly denies human-independence claims and all privileged or operational authority. It does not attest the host, verify signatures or revocations, install a runtime, admit physical evidence, publish A9, or authorize P8.
