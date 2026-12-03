# AL-06-0029 — Suficiencia documental de lectura / Read documentary sufficiency

The versioned `SUFFICIENCY_PLAN` extends the existing `native_family_material`
consumer without changing historical `PLAN` or `READ_PLAN` contracts. It
replays the native raw-content extractor and the receipt material producer,
then reads the retained digest and, for FTP-T06, transfer record. A sidecar
binds the request, attempt, condition, derived case, family and original read
reference before terminal receipt creation; the terminal receipt separately
binds the content-addressed sidecar. No circular self-hash is required.
Records are canonical ASCII JSON, bounded at 4096 bytes. Unknown/missing
records are not interpreted as a negative; wrong identity, role alias and
corrupt support fail closed. The digest record contains observed digest/size;
the FTP record contains final reply code and reported byte count. Only a
consistent digest, original content match, and (for FTP) consistent final
reply 226/250 and count yield CORROBORATED_DOCUMENTARY_CONTENT. FTP reply
semantics here are a deliberately limited documentary comparison, not a
protocol transcript parser or independent confirmation of transfer.

The complete material comparison is not sufficient for technical admission.
Independent target/provenance, preconditions, effective application,
reference custody, physical freshness and operational authority remain
unaccredited. All technical roles remain ND; a documentary contradiction is
not NEGATIVO_VALIDO. Incomplete/contradictory material yields INCONCLUSO;
corroborated content plus available parameter pair yields NO_ADMITIDO.
No contribution, A7 numeric risk, A8 transition or A9 numeric publication
is established. The report replays source and original material, preserving
all durable states. No network access, VM changes or experiments are executed.

Tests: 16 durable synthetic fixture cases (SSH-T06, FTP-T06, SMB-T07,
reconciled, mismatch, missing/contradictory digest and transfer, failed reply,
opaque record, foreign identity, role alias, missing parameter, plan/report
pins). Existing native read extraction and generic family tests remain
unchanged. Other 22 families are not covered by these sidecar parsers;
no production of sidecars by a live collector is added here. This is not
completion of AL06, E4 or P8; AL04/06/07 OPEN, P8 NO-GO.
