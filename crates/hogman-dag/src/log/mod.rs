//! Layer-0 linear hash-chained authority log wire types, canonical CBOR codecs,
//! `CheckpointBlob`, `WrapBlobKey`, `CertGrant`, and out-of-log `RevocationAck`.
//!
//! Layer-0 cleartext spine contains ZERO human names (no member handles, pen names,
//! Sub-Pen names, or share names). All human-readable metadata lives in the `GMK`-encrypted
//! Layer-1 `EncryptedDirectory`.

mod checkpoint;
mod entry;
mod ops;
mod records;
mod revocation_ack;

pub use checkpoint::{CheckpointBlob, genesis_prefix_chain_hash, next_prefix_chain_hash};
pub use entry::{SignedLogEntry, UnsignedLogEntry};
pub use ops::{
    AddDeviceOp, CancelDeleteOp, CommitOwnerEkOp, DeletePenOp, EmitCheckpointOp, GenesisOp,
    GrantSubPenAdminOp, IssueCertGrantOp, LogOp, MAX_ADDITIONAL_REVOKE_DEVICES, RaiseAlgFloorOp,
    RelinkOp, RevokeDeviceOp, RevokeGrantOp, RevokeSubPenAdminOp, RotateOwnerOp,
    RotateRecoveryKeyOp, SelfRevokeDeviceOp, SetDeviceHostOp, SubPenAddMemberOp,
    SubPenRemoveMemberOp,
};
pub use records::{CertGrant, CertGrantScope, DeviceRecord, SubPenAdminDelegation, WrapBlobKey};
pub use revocation_ack::{RevocationAck, RevocationAckBody};
