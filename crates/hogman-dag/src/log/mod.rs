//! Layer-0 linear hash-chained authority log wire types, canonical CBOR codecs,
//! `CheckpointBlob`, `WrapBlobKey`, `CertGrant`, and out-of-log `RevocationAck`.
//!
//! Layer-0 cleartext spine contains ZERO human names (no member handles, pen names,
//! or share names). All human-readable metadata lives in the `GMK`-encrypted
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
    IssueCertGrantOp, LogOp, MAX_ADDITIONAL_REVOKE_DEVICES, RaiseAlgFloorOp, RelinkOp,
    RevokeDeviceOp, RevokeGrantOp, RotateOwnerOp, RotateRecoveryKeyOp, SelfRevokeDeviceOp,
    SetDeviceHostOp,
};
pub use records::{CertGrant, DeviceRecord, WrapBlobKey};
pub use revocation_ack::{RevocationAck, RevocationAckBody};
