# E3.7 — TPM NV candidate contract / Contrato candidato TPM NV

Offline only. The candidate profile is TPM_NT_EXTEND, SHA-256, 32 bytes,
POLICYWRITE, POLICYREAD, POLICY_DELETE and PLATFORMCREATE. Only WRITTEN may
vary; ORDERLY, CLEAR_STCLEAR, alternate authorization paths and lock flags
are excluded. This deliberately conservative proposal is not a policy recipe,
proof of hierarchy protection, allocation, provisioning or device support.
The policy digest must be pinned and its actual policy reviewed separately.

TPMS_NV_PUBLIC wire bytes exclude the TPM2B size prefix. Recompute the Name
from the exact public area, and pin immutable fields separately because WRITTEN
changes the Name. Compare metadata before and after a captured read. This
cannot establish provenance or exclude concurrent writers on physical hardware.
An unwritten genesis can return TPM_RC_NV_UNINITIALIZED; a successful read of
zero from a written index is not equivalent to an unwritten index. Recompute
the expected extension using the native event and compare with the ledger.
Previous digest indicates retry review, expected digest indicates no repeat,
and divergence or other read error blocks. None authorizes any physical action.

References: TCG TPM 2.0 Library Part 1, Architecture, NV Indexes; Part 2,
Structures, TPMA_NV and TPMS_NV_PUBLIC; Part 3, Commands, TPM2_NV_Extend.
No TPM writes, device access, credentials, operational dispatch or P8 admission.
The actual read-only inventory, allocation, policy, trusted transport, exclusive
writer, physical genesis, endurance and power-loss validation remain open.
A privileged actor clearing or replacing the TPM is outside the claimed model.
