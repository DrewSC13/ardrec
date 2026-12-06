# AL-06-0094 — Productor de evaluación de lectura, contrato adelantado AL-07

## Mandato y alcance

`AUTORIZO-REORDENAMIENTO-CICLO-I`: adelantar exclusivamente los contratos informáticos indispensables de AL-07 en la rama DEV-08/09, mantener P8 en NO-GO, sin ejecución física, sin alterar la metodología y conservar el PR conjunto. No implica autorización de instalación privilegiada, provisión de claves físicas, despacho, cierre de AL-07 ni integración remota.

## Implementación

`al07_assessment_contract.produce` reconstruye el informe de riesgo y la procedencia del diario nativo, coteja el catálogo y la calibración externa mediante huellas, y deriva un vector de prueba para las familias SSH-T06, FTP-T06 y SMB-T07. La calibración se vincula a la configuración y fuente congeladas, condición, caso, familia, referencia de contenido, perfil, referencias declarada y efectiva de parámetros y dimensiones matemáticas. Las dimensiones son parámetros de calibración DEV, no mediciones inferidas de un hash. El productor no acepta observaciones arbitrarias. Solo emite un vector positivo de modelo cuando la revisión documental seleccionada es vigente según la política generacional, existe corroboración del contenido y sus registros, se verificaron los bytes de ambos parámetros y coinciden exactamente con la calibración. Una discrepancia, ausencia, conflicto o caducidad mantiene ND; no se infiere evidencia negativa de una diferencia documental. Los casos sin calibración quedan explícitamente no evaluados. El cálculo usa el contrato A6–A7 anterior, con el inventario completo.

`evaluate_signed` reutiliza el verificador Ed25519 anterior con dominios de firma distintos y una vinculación explícita de la calibración y del informe del productor. Una firma válida sobre un vector diferente del producido se rechaza. La revocación firma la huella de la envoltura exacta. Los esquemas históricos conservan su comportamiento y no aceptan el esquema sucesor por sustitución. `verify` y `verify_signed` reconstruyen desde las fuentes, no desde un informe desprendido.

## Límites y aceptación

Las pruebas incluyen material real de las fixtures nativas de las tres familias, SMB conciliado y comparación de un vector firmado frente al productor. Las claves, los datos y la calibración son de prueba; no se acredita origen físico, aplicación efectiva en el objetivo, custodia operativa de claves o vigencia física. El reloj sigue siendo DEV explícito. No se modifica HEAD, no se confirma Rf, no se inicia un intento, no se habilita P8. El archivo matemático de 0093 conserva su contrato histórico; no se presenta como persistencia numérica del nuevo productor. La fuente física acreditada, el perfil semántico sucesor nativo y la publicación numérica condicionada siguen pendientes. DEV-08, DEV-09 y AL-07 permanecen OPEN. No se declara cierre de lotes ni regresión histórica integral.
