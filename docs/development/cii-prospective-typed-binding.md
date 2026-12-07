# CII-AL07-0031: prospective typed material / material tipado prospectivo

`native_dev_binding.build_typed_preparation` builds content-addressed profile and
parameter documents from a verified R389 plan, an explicit native case identity,
retained executable bytes, a declared version and protocol-specific material.
Five common slots are derived directly from the original plan. FTP data-channel
and SMB share slots require explicit material; their bytes alone do not prove
runtime application. No caller-provided executable path is accepted.

`frozen_case_material.review_prepared` reuses the exact catalogue, material and
artifact checks before any result exists. It requires content-addressed profile
and parameter references and returns a separate schema without a request or
result hash. The incorporated `review` continues to require the effective
parameter reference and original request/result pins. Neither is authority.

`native_dev_binding.review_before_reservation` accepts the typed material only
when the request, plan, native published catalogue and characterization agree.
The same locked native store is reread before returning; the typed runtime
parameter blocker is explicit. The historical symbolic review remains intact.
The existing `bind_reserved` and `review_incorporated` are not extended to
claim that an R389 effective-parameter receipt equals a typed profile.

Seven DEV_MODEL tests cover all three protocols, crossed slot bytes, wrong
request and configuration pins, missing protocol material, compatibility with
historical inputs, refusal of substituted effective parameters and read-only
review of 21 roles in a real temporary native store. No guest boot, network,
operational authorization, actual reservation, technical A6 or numeric A9.

## Alcance pendiente

La preparación común de la campaña no sustituye el material específico del
productor, la identificación de clientes efectivos, la configuración A1/A2
aprobada, la autoridad específica consumida, el aislamiento ni la restauración.
No se declara cerrada ninguna obligación DEV ni se modifica P8.
