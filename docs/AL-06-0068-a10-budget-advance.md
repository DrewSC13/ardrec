# AL-06-0068 — Avance A10 por agotamiento / A10 budget exhaustion advance

`advance_invocation_recovery` consumes the existing verified recovery decision. For BUDGET_EXHAUSTED only, it derives a terminal reason bound to the previous HEAD and commits the existing finish operation. It accepts no terminal enum, budget or caller-supplied truth. Inspection, incomplete queries and resolved results keep their existing semantics. Re-entry after a committed finish is read-only. The confirmed generation, services, attempts and reconciliation history remain unchanged; no A9 publication or dispatch is made.

REF-T10 remains partial pending integration of this operation into the effective coordinator entry and recovery paths. Structural and native-semantic fixture observations are separate, not physical evidence. P8 NO-GO; PILOT=0; EXP=0.
