# AL-06-0022 — Material de parámetros / Parameter material

## Español

`native_parameter_material.build` reproduce A6 documental, la procedencia nativa y
la integridad de soportes R361. Vincula un manifiesto separado de parámetros a los
recibos incorporados, al perfil y a las referencias declarada y efectiva. Lee
objetos privados por SHA-256, con límites y comprobaciones de metadatos de R361.
Compara bytes exactos, no equivalencia semántica. La falta de archivos produce ND;
la corrupción y la sustitución de referencias se rechazan. No se leen credenciales
ni se necesitan servicios activos; los objetos deben ser descriptores no sensibles.

El manifiesto debe suministrarse desde custodia local, con pin independiente.
La coincidencia de bytes no prueba que el ejecutor aplicó los parámetros. No se
admiten hechos técnicos ni se publican riesgos, y la vigencia física sigue ND.
Pendientes: productor de parámetros y soportes ligado a ejecución real, perfil
semántico por familia, frescura y publicación numérica A9 versionada. P8 NO-GO.
Las pruebas son exclusivamente fixtures; no cuentan como unidades experimentales.

## English

Replay existing documentary admission and support integrity; bind private parameter
material to incorporated receipts and compare exact bytes using the R361 reader.
A pinned manifest does not establish actual execution parameters, semantic truth,
physical freshness or permission to dispatch. No numeric publication or experimental
acceptance. Tests are fixtures only; operational gates remain unchanged.
