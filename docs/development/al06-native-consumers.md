# AL-06 — Native analytical consumers and consolidation

`native_analytical_consumers.consume` reads only a live, locked `DurableStore` in
`native_semantics_v1`, with the expected HEAD, snapshot and source pins. The
store replays the exact source semantics of the published snapshot. The current
journal supplies pending attempts and unpublished local transitions separately.
`durable_source_guards.inspect` uses this consumer when opened in semantic mode;
its legacy mode and output remain unchanged. No CLI source bundle loader is added.

| Role | Read-side use | Validity and boundary |
|---|---|---|
| characterization | frozen projection, case ordering, dependencies | fixed source, origin zero; no physical accreditation |
| evidence_repository | condition status, documentary attempt inventory | current published generation; vigencia and truth ND |
| execution_counters | incorporated starts and A8 execution input | exact replay of receipts; no-start and pending not counted |
| objective_status | declared inventory and ND satisfaction | same source/generation, no inferred satisfaction |
| history | incorporated receipt inventory and A8 input | no physical chronology or accredited risk samples |
| convergence_window | check exact epsilon and window length, A8 reconstruction | no accredited samples; incomplete window not convergence |
| pending_controls | budgets, controls and structural blockers | pending native journal overrides any stale impression of quiescence; no dispatch |

The producer (`native_analytical_contract`) and archive schema stay unchanged.
Missing, duplicate, foreign, incompatible, stale dynamic and altered objects
are rejected by resolution and deterministic semantic replay before consumption.
The semantic store refuses missing sources and downgrade, and replays every
publication before finalizing a pending simulated custody event. Missing archive
objects fail closed; no orphan adoption. The consumer does not write the store.

A8 uses the real `ordinary_closure` kernel and a verified empty technical risk
history; the per-case declared ceilings are not silently treated as a global
closure budget. A6 remains ND, Rf is not asserted confirmed, and no positive
technical facts are inferred from receipt incorporation. The new report is
not an executable agenda. P8 remains NO-GO. AL-06 physical vigencia, positive
technical evidence, and actual A3–A8 operational consumers remain open pending
validated inputs and subsequent integration; no claim of full obligation closure.
