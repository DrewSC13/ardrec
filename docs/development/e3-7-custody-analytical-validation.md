# E3.7 — Separación de formatos y validación analítica / Format separation and analytical validation

El HEAD de un almacén con custodia simulada utiliza `ardrec-store-1-custody-simulated-v1`. El diario y las generaciones conservan `ardrec-store-1`; el HEAD ordinario no cambia. La reconstrucción del HEAD pendiente y de todos los HEAD históricos reproduce el mismo formato. La supresión aislada de `CUSTODY` no permite abrir un HEAD custodiado por la ruta ordinaria. No se proporciona migración implícita desde el formato de desarrollo 0002: los almacenes de prueba se crean de nuevo. No modificar almacenes existentes para eludir esta restricción.

Las pruebas utilizan exclusivamente fixtures sintéticos de publicación analítica y contadores. Verifican el hash de la instantánea en cada evento, la conservación de los contadores por recibos, la recuperación de publicación pendiente, la pérdida de acuse y el bloqueo ante ausencia de instantánea. No acreditan el contenido semántico de las siete cargas de AL-06, ni constituyen resultados experimentales de riesgo.

Límite: la separación de formatos no autentica un HEAD frente a un actor que puede reconstruir todos los archivos y sus hashes. La simulación no acredita frescura física, protección frente a rollback coordinado, durabilidad ante pérdida de energía ni permiso de ejecución. TPM físico y P8 permanecen bloqueados.
