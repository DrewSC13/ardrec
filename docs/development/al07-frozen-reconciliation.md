# AL-07 — Frozen local reconciliation / Conciliación local vinculada

The strict `reconcile_bound` path consumes a one-use local policy with an independently provided SHA-256, verifies the R189-F1 documentary operator profile, exact existing request and query, configuration, version references, both HEAD pins, worker hash and live local session. It checks before launch, before sending and before durable completion. Revocation does not roll back a completed operation. The historical entry remains for compatibility; neither path dispatches tools.

R189-F1 is not a frozen P7 service profile. Request references and payload bytes are bound but external profile/parameter artifacts, signed operational authorization, independent freshness and physical evidence are not attested. The local pin source must be trustworthy; hostile same-UID code and rollback remain outside this guarantee. AL-04, AL-06, AL-07 remain OPEN; P8=NO-GO.
