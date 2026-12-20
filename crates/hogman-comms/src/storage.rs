//! Zeroizing in-memory [`StorageProvider`] for OpenMLS with strict single-group isolation.
//!
//! Replaces `openmls_memory_storage::MemoryStorage` so that every serialized
//! secret buffer is stored in [`Zeroizing<Vec<u8>>`], overwritten/deleted entries
//! are zeroized on drop, no `unwrap()`/`expect()` calls exist on lock or
//! serialization paths, and snapshot export/import enforces single-group
//! isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::sync::RwLock;

use openmls::prelude::GroupId as MlsGroupId;
use openmls_traits::storage::{CURRENT_VERSION, Entity, StorageProvider, traits};
use serde::Serialize;
use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

/// Entry map stored inside [`ZeroizingStorage`].
pub type StorageEntries = BTreeMap<(String, Vec<u8>), Zeroizing<Vec<u8>>>;

// Non-group-keyed labels (excluded from single-group export/import unless
// explicitly allowlisted by caller for key pairs).
const KEY_PACKAGE_LABEL: &str = "KeyPackage";
const PSK_LABEL: &str = "Psk";
const ENCRYPTION_KEY_PAIR_LABEL: &str = "EncryptionKeyPair";
const SIGNATURE_KEY_PAIR_LABEL: &str = "SignatureKeyPair";

// Tuple-keyed group labels:
// - QueuedProposal: JSON array `[group_id, proposal_ref]` + VERSION
// - EpochKeyPairs: JSON array `[group_id, epoch, leaf_index]` + VERSION
const QUEUED_PROPOSAL_LABEL: &str = "QueuedProposal";
const EPOCH_KEY_PAIRS_LABEL: &str = "EpochKeyPairs";

// Single-group labels keyed by JSON-encoded `group_id` + VERSION.
const TREE_LABEL: &str = "Tree";
const GROUP_CONTEXT_LABEL: &str = "GroupContext";
const INTERIM_TRANSCRIPT_HASH_LABEL: &str = "InterimTranscriptHash";
const CONFIRMATION_TAG_LABEL: &str = "ConfirmationTag";
const JOIN_CONFIG_LABEL: &str = "MlsGroupJoinConfig";
const OWN_LEAF_NODES_LABEL: &str = "OwnLeafNodes";
const GROUP_STATE_LABEL: &str = "GroupState";
const PROPOSAL_QUEUE_REFS_LABEL: &str = "ProposalQueueRefs";
const OWN_LEAF_NODE_INDEX_LABEL: &str = "OwnLeafNodeIndex";
const EPOCH_SECRETS_LABEL: &str = "EpochSecrets";
const RESUMPTION_PSK_STORE_LABEL: &str = "ResumptionPsk";
const MESSAGE_SECRETS_LABEL: &str = "MessageSecrets";

const SINGLE_GROUP_LABELS: &[&str] = &[
    JOIN_CONFIG_LABEL,
    OWN_LEAF_NODES_LABEL,
    GROUP_STATE_LABEL,
    PROPOSAL_QUEUE_REFS_LABEL,
    OWN_LEAF_NODE_INDEX_LABEL,
    EPOCH_SECRETS_LABEL,
    RESUMPTION_PSK_STORE_LABEL,
    MESSAGE_SECRETS_LABEL,
    TREE_LABEL,
    GROUP_CONTEXT_LABEL,
    INTERIM_TRANSCRIPT_HASH_LABEL,
    CONFIRMATION_TAG_LABEL,
];

/// Errors returned by [`ZeroizingStorage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ZeroizingStorageError {
    #[error("storage lock poisoned")]
    LockPoisoned,
    #[error("storage serialization failed")]
    Serialization,
    #[error("unsupported storage method")]
    UnsupportedMethod,
    #[error("invalid storage state")]
    InvalidState,
}

impl From<serde_json::Error> for ZeroizingStorageError {
    fn from(_: serde_json::Error) -> Self {
        Self::Serialization
    }
}

/// Encodes an OpenMLS storage key identifier (such as `GroupId`,
/// `EncryptionKey`, or `SignaturePublicKey`) into the exact unversioned byte
/// representation used by [`ZeroizingStorage`].
///
/// Pass the output of this function into `allowed_enc_keys` and
/// `allowed_sig_pk` when calling [`ZeroizingStorage::export_single_group`].
pub fn encode_storage_id<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, ZeroizingStorageError> {
    serde_json::to_vec(value).map_err(|_| ZeroizingStorageError::Serialization)
}

/// Zeroizing in-memory [`StorageProvider`] implementation for OpenMLS.
///
/// Keys are `(label, key_bytes || version_be)`. Values are stored in
/// [`Zeroizing<Vec<u8>>`] so overwrites, deletions, list rewrites, and drops
/// wipe secret material from memory.
#[derive(Default)]
pub struct ZeroizingStorage {
    values: RwLock<StorageEntries>,
}

impl fmt::Debug for ZeroizingStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ZeroizingStorage");
        match self.values.read() {
            Ok(values) => s.field("entry_count", &values.len()),
            Err(_) => s.field("entry_count", &"<poisoned>"),
        };
        s.finish()
    }
}

impl Drop for ZeroizingStorage {
    fn drop(&mut self) {
        let map = match self.values.get_mut() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Clearing drops every Zeroizing<Vec<u8>> value, zeroizing buffers in place.
        map.clear();
    }
}

impl ZeroizingStorage {
    /// Returns `true` if storage contains any `GroupContext` or `GroupState` entry.
    pub fn has_any_group(&self) -> Result<bool, ZeroizingStorageError> {
        let values = self
            .values
            .read()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        Ok(values
            .keys()
            .any(|(label, _)| label == GROUP_CONTEXT_LABEL || label == GROUP_STATE_LABEL))
    }

    /// Exports only the entries belonging to `expected_group_id`.
    ///
    /// Fails closed with [`ZeroizingStorageError::InvalidState`] if:
    /// - any `GroupContext` or `GroupState` exists for a different group ID, or
    /// - either `GroupContext` or `GroupState` for `expected_group_id` is missing.
    ///
    /// `allowed_enc_keys` must contain unversioned key bytes produced by
    /// [`encode_storage_id`] for each `EncryptionKey` owned by the group.
    /// `allowed_sig_pk`, if `Some`, must contain the unversioned key bytes
    /// produced by [`encode_storage_id`] for the group's `SignaturePublicKey`.
    ///
    /// `KeyPackage`, `Psk`, and entries belonging to other groups or unlisted
    /// key pairs are never exported.
    pub fn export_single_group(
        &self,
        expected_group_id: &MlsGroupId,
        allowed_enc_keys: &BTreeSet<Vec<u8>>,
        allowed_sig_pk: Option<&[u8]>,
    ) -> Result<StorageEntries, ZeroizingStorageError> {
        let expected_gid_json = encode_storage_id(expected_group_id)?;
        let expected_gid_value = serde_json::to_value(expected_group_id)?;

        let values = self
            .values
            .read()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;

        let mut exported = BTreeMap::new();
        let mut group_context_count = 0usize;
        let mut group_state_count = 0usize;

        for ((label, key_bytes), value) in values.iter() {
            match label.as_str() {
                GROUP_CONTEXT_LABEL => {
                    let raw_key = strip_version(key_bytes)?;
                    if raw_key != expected_gid_json.as_slice() {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                    group_context_count += 1;
                    exported.insert(
                        (label.clone(), key_bytes.clone()),
                        Zeroizing::new(value.to_vec()),
                    );
                }
                GROUP_STATE_LABEL => {
                    let raw_key = strip_version(key_bytes)?;
                    if raw_key != expected_gid_json.as_slice() {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                    group_state_count += 1;
                    exported.insert(
                        (label.clone(), key_bytes.clone()),
                        Zeroizing::new(value.to_vec()),
                    );
                }
                other if SINGLE_GROUP_LABELS.contains(&other) => {
                    let raw_key = strip_version(key_bytes)?;
                    if raw_key == expected_gid_json.as_slice() {
                        exported.insert(
                            (label.clone(), key_bytes.clone()),
                            Zeroizing::new(value.to_vec()),
                        );
                    }
                }
                QUEUED_PROPOSAL_LABEL => {
                    if let Ok(raw_key) = strip_version(key_bytes)
                        && tuple_key_matches_group(raw_key, 2, &expected_gid_value)
                    {
                        exported.insert(
                            (label.clone(), key_bytes.clone()),
                            Zeroizing::new(value.to_vec()),
                        );
                    }
                }
                EPOCH_KEY_PAIRS_LABEL => {
                    if let Ok(raw_key) = strip_version(key_bytes)
                        && tuple_key_matches_epoch_key(raw_key, &expected_gid_value)
                    {
                        exported.insert(
                            (label.clone(), key_bytes.clone()),
                            Zeroizing::new(value.to_vec()),
                        );
                    }
                }
                ENCRYPTION_KEY_PAIR_LABEL => {
                    if let Ok(raw_key) = strip_version(key_bytes)
                        && allowed_enc_keys.contains(raw_key)
                    {
                        exported.insert(
                            (label.clone(), key_bytes.clone()),
                            Zeroizing::new(value.to_vec()),
                        );
                    }
                }
                SIGNATURE_KEY_PAIR_LABEL => {
                    if let Some(expected_sig_pk) = allowed_sig_pk
                        && let Ok(raw_key) = strip_version(key_bytes)
                        && raw_key == expected_sig_pk
                    {
                        exported.insert(
                            (label.clone(), key_bytes.clone()),
                            Zeroizing::new(value.to_vec()),
                        );
                    }
                }
                _ => {
                    // Never export KeyPackage, Psk, or unknown labels.
                }
            }
        }

        if group_context_count != 1 || group_state_count != 1 {
            return Err(ZeroizingStorageError::InvalidState);
        }

        Ok(exported)
    }

    /// Reconstructs a [`ZeroizingStorage`] from a validated single-group snapshot.
    ///
    /// Rejects with [`ZeroizingStorageError::InvalidState`] if:
    /// - any label is disallowed or unknown (`KeyPackage`, `Psk`, `Vc*`, etc.),
    /// - any entry lacks the `CURRENT_VERSION` key suffix,
    /// - any group-scoped entry belongs to a group other than `expected_group_id`,
    /// - `GroupContext` count != 1 or `GroupState` count != 1, or
    /// - more than 1 `SignatureKeyPair` entry is present.
    pub fn from_single_group_entries(
        entries: StorageEntries,
        expected_group_id: &MlsGroupId,
    ) -> Result<Self, ZeroizingStorageError> {
        let expected_gid_json = encode_storage_id(expected_group_id)?;
        let expected_gid_value = serde_json::to_value(expected_group_id)?;

        let mut group_context_count = 0usize;
        let mut group_state_count = 0usize;
        let mut sig_key_count = 0usize;

        for (label, key_bytes) in entries.keys() {
            let raw_key = strip_version(key_bytes)?;
            match label.as_str() {
                GROUP_CONTEXT_LABEL => {
                    if raw_key != expected_gid_json.as_slice() {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                    group_context_count += 1;
                }
                GROUP_STATE_LABEL => {
                    if raw_key != expected_gid_json.as_slice() {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                    group_state_count += 1;
                }
                other if SINGLE_GROUP_LABELS.contains(&other) => {
                    if raw_key != expected_gid_json.as_slice() {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                }
                QUEUED_PROPOSAL_LABEL => {
                    if !tuple_key_matches_group(raw_key, 2, &expected_gid_value) {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                }
                EPOCH_KEY_PAIRS_LABEL => {
                    if !tuple_key_matches_epoch_key(raw_key, &expected_gid_value) {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                }
                ENCRYPTION_KEY_PAIR_LABEL => {
                    let _: Value = serde_json::from_slice(raw_key)
                        .map_err(|_| ZeroizingStorageError::InvalidState)?;
                }
                SIGNATURE_KEY_PAIR_LABEL => {
                    let _: Value = serde_json::from_slice(raw_key)
                        .map_err(|_| ZeroizingStorageError::InvalidState)?;
                    sig_key_count += 1;
                    if sig_key_count > 1 {
                        return Err(ZeroizingStorageError::InvalidState);
                    }
                }
                _ => {
                    return Err(ZeroizingStorageError::InvalidState);
                }
            }
        }

        if group_context_count != 1 || group_state_count != 1 {
            return Err(ZeroizingStorageError::InvalidState);
        }

        Ok(Self {
            values: RwLock::new(entries),
        })
    }

    /// Removes all `KeyPackage` entries and any `EncryptionKeyPair` entry whose
    /// unversioned key bytes (without the trailing 2-byte `CURRENT_VERSION`
    /// big-endian suffix) are not present in `keep_enc_keys`.
    ///
    /// Every removed value is a [`Zeroizing<Vec<u8>>`] and is wiped in place
    /// when dropped. Returns the total number of deleted entries.
    pub fn prune_unused_key_packages(
        &self,
        keep_enc_keys: &BTreeSet<Vec<u8>>,
    ) -> Result<usize, ZeroizingStorageError> {
        let mut values = self
            .values
            .write()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;

        let before = values.len();
        values.retain(|(label, key_bytes), _| match label.as_str() {
            KEY_PACKAGE_LABEL => false,
            ENCRYPTION_KEY_PAIR_LABEL => {
                strip_version(key_bytes).is_ok_and(|raw_key| keep_enc_keys.contains(raw_key))
            }
            _ => true,
        });
        Ok(before - values.len())
    }

    fn write<const VERSION: u16>(
        &self,
        label: &str,
        key: Vec<u8>,
        value: Zeroizing<Vec<u8>>,
    ) -> Result<(), ZeroizingStorageError> {
        let mut values = self
            .values
            .write()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        let storage_key = build_storage_key::<VERSION>(label, key);
        // Any replaced Zeroizing<Vec<u8>> is dropped and zeroized immediately.
        values.insert(storage_key, value);
        Ok(())
    }

    fn append<const VERSION: u16>(
        &self,
        label: &str,
        key: Vec<u8>,
        value: Zeroizing<Vec<u8>>,
    ) -> Result<(), ZeroizingStorageError> {
        let mut values = self
            .values
            .write()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        let storage_key = build_storage_key::<VERSION>(label, key);

        let mut list = match values.get(&storage_key) {
            Some(list_bytes) => deserialize_zeroizing_list(list_bytes)?,
            None => Vec::new(),
        };
        list.push(value);

        let encoded = serialize_zeroizing_list(&list)?;
        // Replacing drops and zeroizes the previous buffer.
        values.insert(storage_key, encoded);
        Ok(())
    }

    fn remove_item<const VERSION: u16>(
        &self,
        label: &str,
        key: Vec<u8>,
        value: &Zeroizing<Vec<u8>>,
    ) -> Result<(), ZeroizingStorageError> {
        let mut values = self
            .values
            .write()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        let storage_key = build_storage_key::<VERSION>(label, key);

        let Some(list_bytes) = values.get(&storage_key) else {
            return Ok(());
        };
        let mut list = deserialize_zeroizing_list(list_bytes)?;
        if let Some(pos) = list
            .iter()
            .position(|stored_item| stored_item.as_slice() == value.as_slice())
        {
            // Dropping the removed Zeroizing<Vec<u8>> zeroizes it.
            list.remove(pos);
        }

        if list.is_empty() {
            values.remove(&storage_key);
        } else {
            let encoded = serialize_zeroizing_list(&list)?;
            // Replacing drops and zeroizes the previous buffer.
            values.insert(storage_key, encoded);
        }
        Ok(())
    }

    fn read<const VERSION: u16, V: Entity<VERSION>>(
        &self,
        label: &str,
        key: Vec<u8>,
    ) -> Result<Option<V>, ZeroizingStorageError> {
        let values = self
            .values
            .read()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        let storage_key = build_storage_key::<VERSION>(label, key);

        let Some(value) = values.get(&storage_key) else {
            return Ok(None);
        };
        serde_json::from_slice(value)
            .map(Some)
            .map_err(|_| ZeroizingStorageError::Serialization)
    }

    fn read_list<const VERSION: u16, V: Entity<VERSION>>(
        &self,
        label: &str,
        key: Vec<u8>,
    ) -> Result<Vec<V>, ZeroizingStorageError> {
        let values = self
            .values
            .read()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        let storage_key = build_storage_key::<VERSION>(label, key);

        let Some(list_bytes) = values.get(&storage_key) else {
            return Ok(Vec::new());
        };
        let items = deserialize_zeroizing_list(list_bytes)?;

        items
            .iter()
            .map(|item| serde_json::from_slice(item))
            .collect::<Result<Vec<V>, _>>()
            .map_err(|_| ZeroizingStorageError::Serialization)
    }

    fn delete<const VERSION: u16>(
        &self,
        label: &str,
        key: Vec<u8>,
    ) -> Result<(), ZeroizingStorageError> {
        let mut values = self
            .values
            .write()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;
        let storage_key = build_storage_key::<VERSION>(label, key);
        // Removing drops and zeroizes the stored Zeroizing<Vec<u8>>.
        values.remove(&storage_key);
        Ok(())
    }
}

impl StorageProvider<CURRENT_VERSION> for ZeroizingStorage {
    type Error = ZeroizingStorageError;

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        let proposal_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        let proposal_value = to_zeroizing_json(proposal)?;
        self.write::<CURRENT_VERSION>(QUEUED_PROPOSAL_LABEL, proposal_key, proposal_value)?;

        let refs_key = serde_json::to_vec(group_id)?;
        let ref_value = to_zeroizing_json(proposal_ref)?;
        self.append::<CURRENT_VERSION>(PROPOSAL_QUEUE_REFS_LABEL, refs_key, ref_value)
    }

    fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            TREE_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(tree)?,
        )
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            INTERIM_TRANSCRIPT_HASH_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(interim_transcript_hash)?,
        )
    }

    fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            GROUP_CONTEXT_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(group_context)?,
        )
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            CONFIRMATION_TAG_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(confirmation_tag)?,
        )
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            SIGNATURE_KEY_PAIR_LABEL,
            serde_json::to_vec(public_key)?,
            to_zeroizing_json(signature_key_pair)?,
        )
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.read_list(PROPOSAL_QUEUE_REFS_LABEL, serde_json::to_vec(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let refs: Vec<ProposalRef> =
            self.read_list(PROPOSAL_QUEUE_REFS_LABEL, serde_json::to_vec(group_id)?)?;

        refs.into_iter()
            .map(|proposal_ref| {
                let key = serde_json::to_vec(&(group_id, &proposal_ref))?;
                let proposal = self
                    .read(QUEUED_PROPOSAL_LABEL, key)?
                    .ok_or(ZeroizingStorageError::InvalidState)?;
                Ok((proposal_ref, proposal))
            })
            .collect()
    }

    fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.read(TREE_LABEL, serde_json::to_vec(group_id)?)
    }

    fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.read(GROUP_CONTEXT_LABEL, serde_json::to_vec(group_id)?)
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.read(INTERIM_TRANSCRIPT_HASH_LABEL, serde_json::to_vec(group_id)?)
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.read(CONFIRMATION_TAG_LABEL, serde_json::to_vec(group_id)?)
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.read(SIGNATURE_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            KEY_PACKAGE_LABEL,
            serde_json::to_vec(hash_ref)?,
            to_zeroizing_json(key_package)?,
        )
    }

    fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            PSK_LABEL,
            serde_json::to_vec(psk_id)?,
            to_zeroizing_json(psk)?,
        )
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            ENCRYPTION_KEY_PAIR_LABEL,
            serde_json::to_vec(public_key)?,
            to_zeroizing_json(key_pair)?,
        )
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.read(KEY_PACKAGE_LABEL, serde_json::to_vec(hash_ref)?)
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.read(PSK_LABEL, serde_json::to_vec(psk_id)?)
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.read(ENCRYPTION_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(SIGNATURE_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(ENCRYPTION_KEY_PAIR_LABEL, serde_json::to_vec(public_key)?)
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(KEY_PACKAGE_LABEL, serde_json::to_vec(hash_ref)?)
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(PSK_LABEL, serde_json::to_vec(psk_id)?)
    }

    fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.read(GROUP_STATE_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            GROUP_STATE_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(group_state)?,
        )
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(GROUP_STATE_LABEL, serde_json::to_vec(group_id)?)
    }

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.read(MESSAGE_SECRETS_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            MESSAGE_SECRETS_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(message_secrets)?,
        )
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(MESSAGE_SECRETS_LABEL, serde_json::to_vec(group_id)?)
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.read(RESUMPTION_PSK_STORE_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            RESUMPTION_PSK_STORE_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(resumption_psk_store)?,
        )
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(RESUMPTION_PSK_STORE_LABEL, serde_json::to_vec(group_id)?)
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.read(OWN_LEAF_NODE_INDEX_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            OWN_LEAF_NODE_INDEX_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(own_leaf_index)?,
        )
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(OWN_LEAF_NODE_INDEX_LABEL, serde_json::to_vec(group_id)?)
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.read(EPOCH_SECRETS_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            EPOCH_SECRETS_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(group_epoch_secrets)?,
        )
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(EPOCH_SECRETS_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let value = to_zeroizing_json(key_pairs)?;
        self.write::<CURRENT_VERSION>(EPOCH_KEY_PAIRS_LABEL, key, value)
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        let storage_key = build_storage_key::<CURRENT_VERSION>(EPOCH_KEY_PAIRS_LABEL, key);
        let values = self
            .values
            .read()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;

        let Some(value) = values.get(&storage_key) else {
            return Ok(Vec::new());
        };
        serde_json::from_slice(value).map_err(|_| ZeroizingStorageError::Serialization)
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        let key = epoch_key_pairs_id(group_id, epoch, leaf_index)?;
        self.delete::<CURRENT_VERSION>(EPOCH_KEY_PAIRS_LABEL, key)
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let refs_key = build_storage_key::<CURRENT_VERSION>(
            PROPOSAL_QUEUE_REFS_LABEL,
            serde_json::to_vec(group_id)?,
        );
        // Hold write lock across reading refs and deleting proposals + refs.
        let mut values = self
            .values
            .write()
            .map_err(|_| ZeroizingStorageError::LockPoisoned)?;

        let proposal_refs: Vec<ProposalRef> = match values.get(&refs_key) {
            Some(list_bytes) => {
                let items = deserialize_zeroizing_list(list_bytes)?;
                items
                    .iter()
                    .map(|item| serde_json::from_slice(item))
                    .collect::<Result<Vec<ProposalRef>, _>>()?
            }
            None => Vec::new(),
        };

        for proposal_ref in proposal_refs {
            let prop_key = build_storage_key::<CURRENT_VERSION>(
                QUEUED_PROPOSAL_LABEL,
                serde_json::to_vec(&(group_id, &proposal_ref))?,
            );
            values.remove(&prop_key);
        }
        values.remove(&refs_key);
        Ok(())
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.read(JOIN_CONFIG_LABEL, serde_json::to_vec(group_id)?)
    }

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.write::<CURRENT_VERSION>(
            JOIN_CONFIG_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(config)?,
        )
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.read_list(OWN_LEAF_NODES_LABEL, serde_json::to_vec(group_id)?)
    }

    fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        self.append::<CURRENT_VERSION>(
            OWN_LEAF_NODES_LABEL,
            serde_json::to_vec(group_id)?,
            to_zeroizing_json(leaf_node)?,
        )
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, serde_json::to_vec(group_id)?)
    }

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(JOIN_CONFIG_LABEL, serde_json::to_vec(group_id)?)
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(TREE_LABEL, serde_json::to_vec(group_id)?)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(CONFIRMATION_TAG_LABEL, serde_json::to_vec(group_id)?)
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(GROUP_CONTEXT_LABEL, serde_json::to_vec(group_id)?)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete::<CURRENT_VERSION>(INTERIM_TRANSCRIPT_HASH_LABEL, serde_json::to_vec(group_id)?)
    }

    fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        let refs_key = serde_json::to_vec(group_id)?;
        let ref_value = to_zeroizing_json(proposal_ref)?;
        self.remove_item::<CURRENT_VERSION>(PROPOSAL_QUEUE_REFS_LABEL, refs_key, &ref_value)?;

        let proposal_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        self.delete::<CURRENT_VERSION>(QUEUED_PROPOSAL_LABEL, proposal_key)
    }
}

struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn to_zeroizing_json<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Zeroizing<Vec<u8>>, ZeroizingStorageError> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *buf, value)?;
    Ok(buf)
}

fn build_storage_key<const V: u16>(label: &str, mut key: Vec<u8>) -> (String, Vec<u8>) {
    key.extend_from_slice(&V.to_be_bytes());
    (label.to_owned(), key)
}

fn strip_version(key_bytes: &[u8]) -> Result<&[u8], ZeroizingStorageError> {
    let version = CURRENT_VERSION.to_be_bytes();
    key_bytes
        .strip_suffix(&version)
        .ok_or(ZeroizingStorageError::InvalidState)
}

fn tuple_key_matches_group(raw_key: &[u8], expected_len: usize, expected_gid: &Value) -> bool {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(raw_key) else {
        return false;
    };
    items.len() == expected_len && items.first() == Some(expected_gid)
}

fn tuple_key_matches_epoch_key(raw_key: &[u8], expected_gid: &Value) -> bool {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(raw_key) else {
        return false;
    };
    items.len() == 3
        && items.first() == Some(expected_gid)
        && items
            .get(2)
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .is_some()
}

fn epoch_key_pairs_id(
    group_id: &impl traits::GroupId<CURRENT_VERSION>,
    epoch: &impl traits::EpochKey<CURRENT_VERSION>,
    leaf_index: u32,
) -> Result<Vec<u8>, ZeroizingStorageError> {
    serde_json::to_vec(&(group_id, epoch, leaf_index))
        .map_err(|_| ZeroizingStorageError::Serialization)
}

fn deserialize_zeroizing_list(
    list_bytes: &Zeroizing<Vec<u8>>,
) -> Result<Vec<Zeroizing<Vec<u8>>>, ZeroizingStorageError> {
    // First pass: measure outer and inner lengths without allocating any
    // non-zeroizing secret byte buffers.
    let mut deserializer = serde_json::Deserializer::from_slice(list_bytes);
    let lengths = ListShapeSeed.deserialize(&mut deserializer)?;
    deserializer.end()?;

    // Pre-size every buffer inside Zeroizing<Vec<u8>> so no secret bytes are
    // ever copied to unwiped freed heap memory during reallocation or on error.
    let mut items: Vec<Zeroizing<Vec<u8>>> = lengths
        .iter()
        .map(|&len| Zeroizing::new(Vec::with_capacity(len)))
        .collect();

    let mut deserializer = serde_json::Deserializer::from_slice(list_bytes);
    FillListSeed {
        items: &mut items,
        expected_lengths: &lengths,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;

    Ok(items)
}

fn serialize_zeroizing_list(
    items: &[Zeroizing<Vec<u8>>],
) -> Result<Zeroizing<Vec<u8>>, ZeroizingStorageError> {
    let refs: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
    to_zeroizing_json(&refs)
}

struct ByteArrayLenSeed;

impl<'de> DeserializeSeed<'de> for ByteArrayLenSeed {
    type Value = usize;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ByteArrayLenVisitor;

        impl<'de> Visitor<'de> for ByteArrayLenVisitor {
            type Value = usize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a byte array")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut count = 0usize;
                while seq.next_element::<u8>()?.is_some() {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| de::Error::custom("byte array length overflow"))?;
                }
                Ok(count)
            }
        }

        deserializer.deserialize_seq(ByteArrayLenVisitor)
    }
}

struct ListShapeSeed;

impl<'de> DeserializeSeed<'de> for ListShapeSeed {
    type Value = Vec<usize>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ListShapeVisitor;

        impl<'de> Visitor<'de> for ListShapeVisitor {
            type Value = Vec<usize>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a list of byte arrays")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut lengths = Vec::new();
                while let Some(len) = seq.next_element_seed(ByteArrayLenSeed)? {
                    lengths.push(len);
                }
                Ok(lengths)
            }
        }

        deserializer.deserialize_seq(ListShapeVisitor)
    }
}

struct FillBytesSeed<'a> {
    buf: &'a mut Zeroizing<Vec<u8>>,
    expected_len: usize,
}

impl<'de> DeserializeSeed<'de> for FillBytesSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FillBytesVisitor<'a> {
            buf: &'a mut Zeroizing<Vec<u8>>,
            expected_len: usize,
        }

        impl<'de> Visitor<'de> for FillBytesVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a byte array")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while let Some(byte) = seq.next_element::<u8>()? {
                    if self.buf.len() >= self.expected_len {
                        return Err(de::Error::custom("byte array length mismatch"));
                    }
                    self.buf.push(byte);
                }
                if self.buf.len() != self.expected_len {
                    return Err(de::Error::custom("byte array length mismatch"));
                }
                Ok(())
            }
        }

        deserializer.deserialize_seq(FillBytesVisitor {
            buf: self.buf,
            expected_len: self.expected_len,
        })
    }
}

struct FillListSeed<'a> {
    items: &'a mut [Zeroizing<Vec<u8>>],
    expected_lengths: &'a [usize],
}

impl<'de> DeserializeSeed<'de> for FillListSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FillListVisitor<'a> {
            items: &'a mut [Zeroizing<Vec<u8>>],
            expected_lengths: &'a [usize],
        }

        impl<'de> Visitor<'de> for FillListVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a list of byte arrays")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut idx = 0usize;
                for (item, &expected_len) in self.items.iter_mut().zip(self.expected_lengths.iter())
                {
                    let Some(()) = seq.next_element_seed(FillBytesSeed {
                        buf: item,
                        expected_len,
                    })?
                    else {
                        return Err(de::Error::custom("list length mismatch"));
                    };
                    idx += 1;
                }
                if idx != self.items.len() || seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("list length mismatch"));
                }
                Ok(())
            }
        }

        deserializer.deserialize_seq(FillListVisitor {
            items: self.items,
            expected_lengths: self.expected_lengths,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_traits::storage::Key;
    use serde::Deserialize;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct TestBytes(Vec<u8>);

    impl Key<CURRENT_VERSION> for TestBytes {}
    impl Entity<CURRENT_VERSION> for TestBytes {}
    impl traits::GroupContext<CURRENT_VERSION> for TestBytes {}
    impl traits::GroupState<CURRENT_VERSION> for TestBytes {}
    impl traits::TreeSync<CURRENT_VERSION> for TestBytes {}
    impl traits::GroupEpochSecrets<CURRENT_VERSION> for TestBytes {}
    impl traits::LeafNode<CURRENT_VERSION> for TestBytes {}
    impl traits::ProposalRef<CURRENT_VERSION> for TestBytes {}
    impl traits::QueuedProposal<CURRENT_VERSION> for TestBytes {}
    impl traits::HashReference<CURRENT_VERSION> for TestBytes {}
    impl traits::KeyPackage<CURRENT_VERSION> for TestBytes {}
    impl traits::PskId<CURRENT_VERSION> for TestBytes {}
    impl traits::PskBundle<CURRENT_VERSION> for TestBytes {}
    impl traits::EncryptionKey<CURRENT_VERSION> for TestBytes {}
    impl traits::HpkeKeyPair<CURRENT_VERSION> for TestBytes {}
    impl traits::SignaturePublicKey<CURRENT_VERSION> for TestBytes {}
    impl traits::SignatureKeyPair<CURRENT_VERSION> for TestBytes {}

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct TestEpoch(u64);

    impl Key<CURRENT_VERSION> for TestEpoch {}
    impl traits::EpochKey<CURRENT_VERSION> for TestEpoch {}

    fn entry_count(storage: &ZeroizingStorage) -> usize {
        storage.values.read().expect("lock").len()
    }

    fn gid(byte: u8) -> MlsGroupId {
        MlsGroupId::from_slice(&[byte; 32])
    }

    fn tb(bytes: &[u8]) -> TestBytes {
        TestBytes(bytes.to_vec())
    }

    #[test]
    fn write_overwrite_read_delete_roundtrip() {
        let storage = ZeroizingStorage::default();
        let g = gid(0x01);

        assert_eq!(storage.tree::<_, TestBytes>(&g).expect("read"), None);

        storage.write_tree(&g, &tb(b"secret-v1")).expect("write");
        assert_eq!(entry_count(&storage), 1);
        assert_eq!(
            storage.tree::<_, TestBytes>(&g).expect("read"),
            Some(tb(b"secret-v1"))
        );

        storage
            .write_tree(&g, &tb(b"secret-v2"))
            .expect("overwrite");
        assert_eq!(entry_count(&storage), 1);
        assert_eq!(
            storage.tree::<_, TestBytes>(&g).expect("read"),
            Some(tb(b"secret-v2"))
        );

        storage.delete_tree(&g).expect("delete");
        assert_eq!(entry_count(&storage), 0);
        assert_eq!(storage.tree::<_, TestBytes>(&g).expect("read"), None);
    }

    #[test]
    fn append_remove_item_read_list_and_clear_proposal_queue() {
        let storage = ZeroizingStorage::default();
        let g = gid(0x02);

        assert!(
            storage
                .own_leaf_nodes::<_, TestBytes>(&g)
                .expect("read")
                .is_empty()
        );
        storage
            .append_own_leaf_node(&g, &tb(b"n1"))
            .expect("append");
        storage
            .append_own_leaf_node(&g, &tb(b"n2"))
            .expect("append");
        assert_eq!(
            storage.own_leaf_nodes::<_, TestBytes>(&g).expect("read"),
            vec![tb(b"n1"), tb(b"n2")]
        );
        storage.delete_own_leaf_nodes(&g).expect("delete");
        assert_eq!(entry_count(&storage), 0);

        let r1 = tb(b"ref-1");
        let r2 = tb(b"ref-2");
        storage
            .queue_proposal(&g, &r1, &tb(b"prop-1"))
            .expect("queue 1");
        storage
            .queue_proposal(&g, &r2, &tb(b"prop-2"))
            .expect("queue 2");

        assert_eq!(
            storage
                .queued_proposal_refs::<_, TestBytes>(&g)
                .expect("refs"),
            vec![r1.clone(), r2.clone()]
        );
        assert_eq!(
            storage
                .queued_proposals::<_, TestBytes, TestBytes>(&g)
                .expect("proposals"),
            vec![(r1.clone(), tb(b"prop-1")), (r2.clone(), tb(b"prop-2"))]
        );

        storage.remove_proposal(&g, &r1).expect("remove 1");
        assert_eq!(
            storage
                .queued_proposals::<_, TestBytes, TestBytes>(&g)
                .expect("proposals"),
            vec![(r2.clone(), tb(b"prop-2"))]
        );

        storage
            .clear_proposal_queue::<_, TestBytes>(&g)
            .expect("clear");
        assert_eq!(entry_count(&storage), 0);
        assert!(
            storage
                .queued_proposals::<_, TestBytes, TestBytes>(&g)
                .expect("proposals")
                .is_empty()
        );

        // Missing QueuedProposal for an existing ref must fail closed instead of panicking.
        storage
            .queue_proposal(&g, &r1, &tb(b"prop-1"))
            .expect("queue");
        storage
            .delete::<CURRENT_VERSION>(
                QUEUED_PROPOSAL_LABEL,
                serde_json::to_vec(&(&g, &r1)).expect("key"),
            )
            .expect("delete raw proposal");
        assert_eq!(
            storage
                .queued_proposals::<_, TestBytes, TestBytes>(&g)
                .unwrap_err(),
            ZeroizingStorageError::InvalidState
        );
    }

    #[test]
    fn encryption_epoch_key_pairs_roundtrip_and_delete() {
        let storage = ZeroizingStorage::default();
        let g = gid(0x03);
        let epoch = TestEpoch(7);

        assert!(
            storage
                .encryption_epoch_key_pairs::<_, _, TestBytes>(&g, &epoch, 2)
                .expect("read")
                .is_empty()
        );

        let kps = vec![tb(b"kp-a"), tb(b"kp-b")];
        storage
            .write_encryption_epoch_key_pairs(&g, &epoch, 2, &kps)
            .expect("write");
        assert_eq!(
            storage
                .encryption_epoch_key_pairs::<_, _, TestBytes>(&g, &epoch, 2)
                .expect("read"),
            kps
        );
        assert!(
            storage
                .encryption_epoch_key_pairs::<_, _, TestBytes>(&g, &epoch, 3)
                .expect("read other leaf")
                .is_empty()
        );

        storage
            .delete_encryption_epoch_key_pairs(&g, &epoch, 2)
            .expect("delete");
        assert_eq!(entry_count(&storage), 0);
    }

    #[test]
    fn has_any_group_tracks_context_and_state() {
        let storage = ZeroizingStorage::default();
        let g = gid(0x04);
        assert!(!storage.has_any_group().expect("empty"));

        storage
            .write_key_package(&tb(b"kp-ref"), &tb(b"kp-val"))
            .expect("kp");
        storage
            .write_psk(&tb(b"psk-id"), &tb(b"psk-val"))
            .expect("psk");
        assert!(!storage.has_any_group().expect("no group yet"));

        storage.write_context(&g, &tb(b"ctx")).expect("ctx");
        assert!(storage.has_any_group().expect("has ctx"));

        storage.delete_context(&g).expect("del ctx");
        assert!(!storage.has_any_group().expect("cleared ctx"));

        storage.write_group_state(&g, &tb(b"state")).expect("state");
        assert!(storage.has_any_group().expect("has state"));

        storage.delete_group_state(&g).expect("del state");
        assert!(!storage.has_any_group().expect("cleared state"));
    }

    #[test]
    fn export_single_group_filters_and_fails_closed() {
        let storage = ZeroizingStorage::default();
        let g_a = gid(0x10);
        let g_b = gid(0x20);

        let enc_allowed = tb(b"enc-allowed");
        let enc_other = tb(b"enc-other");
        let sig_allowed = tb(b"sig-allowed");
        let sig_other = tb(b"sig-other");

        storage.write_context(&g_a, &tb(b"ctx-a")).expect("ctx-a");
        storage.write_group_state(&g_a, &tb(b"st-a")).expect("st-a");
        storage.write_tree(&g_a, &tb(b"tree-a")).expect("tree-a");
        storage
            .write_group_epoch_secrets(&g_a, &tb(b"sec-a"))
            .expect("sec-a");
        storage
            .queue_proposal(&g_a, &tb(b"r-a"), &tb(b"p-a"))
            .expect("p-a");
        storage
            .write_encryption_epoch_key_pairs(&g_a, &TestEpoch(1), 0, &[tb(b"ekp-a")])
            .expect("ekp-a");

        // Entries that must be excluded on export.
        storage
            .write_key_package(&tb(b"kp-ref"), &tb(b"kp-secret"))
            .expect("kp");
        storage
            .write_psk(&tb(b"psk-id"), &tb(b"psk-secret"))
            .expect("psk");
        storage
            .write_encryption_key_pair(&enc_allowed, &tb(b"enc-kp-allowed"))
            .expect("enc-allowed");
        storage
            .write_encryption_key_pair(&enc_other, &tb(b"enc-kp-other"))
            .expect("enc-other");
        storage
            .write_signature_key_pair(&sig_allowed, &tb(b"sig-kp-allowed"))
            .expect("sig-allowed");
        storage
            .write_signature_key_pair(&sig_other, &tb(b"sig-kp-other"))
            .expect("sig-other");
        storage
            .queue_proposal(&g_b, &tb(b"r-b"), &tb(b"p-b"))
            .expect("p-b");
        storage
            .write_encryption_epoch_key_pairs(&g_b, &TestEpoch(1), 0, &[tb(b"ekp-b")])
            .expect("ekp-b");
        storage.write_tree(&g_b, &tb(b"tree-b")).expect("tree-b");

        let mut allowed_enc = BTreeSet::new();
        allowed_enc.insert(encode_storage_id(&enc_allowed).expect("enc id"));
        let allowed_sig = encode_storage_id(&sig_allowed).expect("sig id");

        let exported = storage
            .export_single_group(&g_a, &allowed_enc, Some(&allowed_sig))
            .expect("export");

        assert!(
            exported
                .keys()
                .all(|(l, _)| l != KEY_PACKAGE_LABEL && l != PSK_LABEL)
        );
        let restored = ZeroizingStorage::from_single_group_entries(exported, &g_a).expect("import");

        assert_eq!(
            restored.group_context::<_, TestBytes>(&g_a).expect("ctx"),
            Some(tb(b"ctx-a"))
        );
        assert_eq!(
            restored.group_state::<TestBytes, _>(&g_a).expect("st"),
            Some(tb(b"st-a"))
        );
        assert_eq!(
            restored.tree::<_, TestBytes>(&g_a).expect("tree"),
            Some(tb(b"tree-a"))
        );
        assert_eq!(
            restored
                .encryption_key_pair::<TestBytes, _>(&enc_allowed)
                .expect("enc allowed"),
            Some(tb(b"enc-kp-allowed"))
        );
        assert_eq!(
            restored
                .encryption_key_pair::<TestBytes, _>(&enc_other)
                .expect("enc other"),
            None
        );
        assert_eq!(
            restored
                .signature_key_pair::<_, TestBytes>(&sig_allowed)
                .expect("sig allowed"),
            Some(tb(b"sig-kp-allowed"))
        );
        assert_eq!(
            restored
                .signature_key_pair::<_, TestBytes>(&sig_other)
                .expect("sig other"),
            None
        );
        assert!(
            restored
                .queued_proposals::<_, TestBytes, TestBytes>(&g_b)
                .expect("g_b props")
                .is_empty()
        );
        assert!(
            restored
                .encryption_epoch_key_pairs::<_, _, TestBytes>(&g_b, &TestEpoch(1), 0)
                .expect("g_b ekp")
                .is_empty()
        );

        // Passing None for allowed_sig_pk excludes SignatureKeyPair.
        let exported_no_sig = storage
            .export_single_group(&g_a, &allowed_enc, None)
            .expect("export no sig");
        assert!(
            exported_no_sig
                .keys()
                .all(|(l, _)| l != SIGNATURE_KEY_PAIR_LABEL)
        );

        // Foreign GroupContext fails closed.
        storage.write_context(&g_b, &tb(b"ctx-b")).expect("ctx-b");
        assert_eq!(
            storage
                .export_single_group(&g_a, &allowed_enc, None)
                .unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // Foreign GroupState (without foreign GroupContext) fails closed.
        storage.delete_context(&g_b).expect("del ctx-b");
        storage.write_group_state(&g_b, &tb(b"st-b")).expect("st-b");
        assert_eq!(
            storage
                .export_single_group(&g_a, &allowed_enc, None)
                .unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // Missing GroupState or GroupContext for expected group fails closed.
        storage.delete_group_state(&g_b).expect("del st-b");
        storage.delete_group_state(&g_a).expect("del st-a");
        assert_eq!(
            storage
                .export_single_group(&g_a, &allowed_enc, None)
                .unwrap_err(),
            ZeroizingStorageError::InvalidState
        );
        storage.write_group_state(&g_a, &tb(b"st-a")).expect("st-a");
        storage.delete_context(&g_a).expect("del ctx-a");
        assert_eq!(
            storage
                .export_single_group(&g_a, &allowed_enc, None)
                .unwrap_err(),
            ZeroizingStorageError::InvalidState
        );
    }

    #[test]
    fn from_single_group_entries_rejects_invalid_entries() {
        let g_a = gid(0x30);
        let g_b = gid(0x40);

        let base_entries = || -> StorageEntries {
            let s = ZeroizingStorage::default();
            s.write_context(&g_a, &tb(b"ctx")).expect("ctx");
            s.write_group_state(&g_a, &tb(b"st")).expect("st");
            s.export_single_group(&g_a, &BTreeSet::new(), None)
                .expect("export")
        };

        // Disallowed labels.
        for bad_label in [
            KEY_PACKAGE_LABEL,
            PSK_LABEL,
            "ApplicationExportTree",
            "VcEmulationEpochState",
            "UnknownLabel",
        ] {
            let mut entries = base_entries();
            entries.insert(
                build_storage_key::<CURRENT_VERSION>(bad_label, b"\"k\"".to_vec()),
                Zeroizing::new(b"\"v\"".to_vec()),
            );
            assert_eq!(
                ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
                ZeroizingStorageError::InvalidState,
                "label {bad_label} should be rejected"
            );
        }

        // Wrong group_id in single-group entry.
        let mut entries = base_entries();
        entries.insert(
            build_storage_key::<CURRENT_VERSION>(TREE_LABEL, encode_storage_id(&g_b).expect("id")),
            Zeroizing::new(b"\"t\"".to_vec()),
        );
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // Wrong group_id in tuple-keyed QueuedProposal and EpochKeyPairs.
        let mut entries = base_entries();
        entries.insert(
            build_storage_key::<CURRENT_VERSION>(
                QUEUED_PROPOSAL_LABEL,
                serde_json::to_vec(&(&g_b, &tb(b"r"))).expect("key"),
            ),
            Zeroizing::new(b"\"p\"".to_vec()),
        );
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        let mut entries = base_entries();
        entries.insert(
            build_storage_key::<CURRENT_VERSION>(
                EPOCH_KEY_PAIRS_LABEL,
                serde_json::to_vec(&(&g_b, &TestEpoch(1), 0u32)).expect("key"),
            ),
            Zeroizing::new(b"[]".to_vec()),
        );
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // Missing GroupContext / missing GroupState.
        let mut entries = base_entries();
        entries.retain(|(l, _), _| l != GROUP_CONTEXT_LABEL);
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        let mut entries = base_entries();
        entries.retain(|(l, _), _| l != GROUP_STATE_LABEL);
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // >1 GroupContext (second with wrong group ID).
        let mut entries = base_entries();
        entries.insert(
            build_storage_key::<CURRENT_VERSION>(
                GROUP_CONTEXT_LABEL,
                encode_storage_id(&g_b).expect("id"),
            ),
            Zeroizing::new(b"\"ctx-b\"".to_vec()),
        );
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // >1 SignatureKeyPair.
        let mut entries = base_entries();
        entries.insert(
            build_storage_key::<CURRENT_VERSION>(
                SIGNATURE_KEY_PAIR_LABEL,
                encode_storage_id(&tb(b"sig-1")).expect("id"),
            ),
            Zeroizing::new(b"\"s1\"".to_vec()),
        );
        entries.insert(
            build_storage_key::<CURRENT_VERSION>(
                SIGNATURE_KEY_PAIR_LABEL,
                encode_storage_id(&tb(b"sig-2")).expect("id"),
            ),
            Zeroizing::new(b"\"s2\"".to_vec()),
        );
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );

        // Wrong version suffix.
        let mut entries = base_entries();
        let mut bad_key = encode_storage_id(&g_a).expect("id");
        bad_key.extend_from_slice(&(CURRENT_VERSION + 1).to_be_bytes());
        entries.insert(
            (TREE_LABEL.to_owned(), bad_key),
            Zeroizing::new(b"\"t\"".to_vec()),
        );
        assert_eq!(
            ZeroizingStorage::from_single_group_entries(entries, &g_a).unwrap_err(),
            ZeroizingStorageError::InvalidState
        );
    }

    #[test]
    fn debug_redacts_stored_values() {
        let storage = ZeroizingStorage::default();
        let g = gid(0x55);
        let sentinel = "SUPER_SECRET_KEY_MATERIAL_DO_NOT_LOG";
        storage
            .write_group_epoch_secrets(&g, &tb(sentinel.as_bytes()))
            .expect("write");

        let rendered = format!("{storage:?}");
        assert!(rendered.contains("entry_count"));
        assert!(rendered.contains('1'));
        assert!(!rendered.contains(sentinel));
        assert!(!rendered.contains("EpochSecrets"));
    }

    #[test]
    fn prune_unused_key_packages_removes_ephemeral_entries_and_preserves_group_state() {
        let storage = ZeroizingStorage::default();
        let g = gid(0x66);
        let enc_keep_1 = tb(b"enc-keep-1");
        let enc_keep_2 = tb(b"enc-keep-2");
        let enc_drop = tb(b"enc-drop");
        let sig_pk = tb(b"sig-pk");
        let psk_id = tb(b"psk-id");

        storage.write_context(&g, &tb(b"ctx")).expect("ctx");
        storage.write_group_state(&g, &tb(b"st")).expect("st");
        storage.write_tree(&g, &tb(b"tree")).expect("tree");
        storage
            .write_signature_key_pair(&sig_pk, &tb(b"sig-kp"))
            .expect("sig");
        storage.write_psk(&psk_id, &tb(b"psk-val")).expect("psk");

        storage
            .write_key_package(&tb(b"kp-1"), &tb(b"kp-secret-1"))
            .expect("kp-1");
        storage
            .write_key_package(&tb(b"kp-2"), &tb(b"kp-secret-2"))
            .expect("kp-2");
        storage
            .write_encryption_key_pair(&enc_keep_1, &tb(b"enc-val-1"))
            .expect("enc-keep-1");
        storage
            .write_encryption_key_pair(&enc_keep_2, &tb(b"enc-val-2"))
            .expect("enc-keep-2");
        storage
            .write_encryption_key_pair(&enc_drop, &tb(b"enc-val-drop"))
            .expect("enc-drop");

        // Wrong-version EncryptionKeyPair entry must also be pruned (fail closed).
        let mut bad_enc_key = encode_storage_id(&tb(b"enc-bad-ver")).expect("id");
        bad_enc_key.extend_from_slice(&(CURRENT_VERSION + 1).to_be_bytes());
        storage.values.write().expect("lock").insert(
            (ENCRYPTION_KEY_PAIR_LABEL.to_owned(), bad_enc_key),
            Zeroizing::new(b"\"stale\"".to_vec()),
        );

        let mut keep = BTreeSet::new();
        keep.insert(encode_storage_id(&enc_keep_1).expect("id 1"));
        keep.insert(encode_storage_id(&enc_keep_2).expect("id 2"));

        let removed = storage.prune_unused_key_packages(&keep).expect("prune");
        assert_eq!(removed, 4);

        // Idempotent on repeat call.
        assert_eq!(
            storage.prune_unused_key_packages(&keep).expect("prune 2"),
            0
        );

        assert_eq!(
            storage
                .key_package::<_, TestBytes>(&tb(b"kp-1"))
                .expect("read kp-1"),
            None
        );
        assert_eq!(
            storage
                .key_package::<_, TestBytes>(&tb(b"kp-2"))
                .expect("read kp-2"),
            None
        );
        assert_eq!(
            storage
                .encryption_key_pair::<TestBytes, _>(&enc_drop)
                .expect("read enc-drop"),
            None
        );
        assert_eq!(
            storage
                .encryption_key_pair::<TestBytes, _>(&enc_keep_1)
                .expect("read enc-keep-1"),
            Some(tb(b"enc-val-1"))
        );
        assert_eq!(
            storage
                .encryption_key_pair::<TestBytes, _>(&enc_keep_2)
                .expect("read enc-keep-2"),
            Some(tb(b"enc-val-2"))
        );

        // Group state, signature key pair, and PSK remain intact.
        assert_eq!(
            storage.group_context::<_, TestBytes>(&g).expect("ctx"),
            Some(tb(b"ctx"))
        );
        assert_eq!(
            storage.group_state::<TestBytes, _>(&g).expect("st"),
            Some(tb(b"st"))
        );
        assert_eq!(
            storage.tree::<_, TestBytes>(&g).expect("tree"),
            Some(tb(b"tree"))
        );
        assert_eq!(
            storage
                .signature_key_pair::<_, TestBytes>(&sig_pk)
                .expect("sig"),
            Some(tb(b"sig-kp"))
        );
        assert_eq!(
            storage.psk::<TestBytes, _>(&psk_id).expect("psk"),
            Some(tb(b"psk-val"))
        );

        // Empty allowlist removes remaining EncryptionKeyPair entries while keeping group state.
        assert_eq!(
            storage
                .prune_unused_key_packages(&BTreeSet::new())
                .expect("prune all"),
            2
        );
        assert_eq!(
            storage
                .encryption_key_pair::<TestBytes, _>(&enc_keep_1)
                .expect("read enc-keep-1 after"),
            None
        );
        assert_eq!(
            storage
                .encryption_key_pair::<TestBytes, _>(&enc_keep_2)
                .expect("read enc-keep-2 after"),
            None
        );
        assert!(storage.has_any_group().expect("group intact"));
    }

    #[test]
    fn to_zeroizing_json_and_list_ops_presize_and_roundtrip() {
        // Exact pre-sizing for to_zeroizing_json.
        for payload in [tb(b""), tb(b"secret"), tb(&[0xAB; 512])] {
            let expected = serde_json::to_vec(&payload).expect("expected json");
            let buf = to_zeroizing_json(&payload).expect("zeroizing json");
            assert_eq!(buf.len(), buf.capacity());
            assert_eq!(buf.as_slice(), expected.as_slice());
        }

        // ByteCounter overflow returns OutOfMemory.
        let mut counter = ByteCounter(usize::MAX - 1);
        let err = io::Write::write(&mut counter, &[1, 2]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);

        // Exact pre-sizing and round-trip for serialize/deserialize_zeroizing_list.
        let empty: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let encoded_empty = serialize_zeroizing_list(&empty).expect("encode empty");
        assert_eq!(encoded_empty.len(), encoded_empty.capacity());
        assert!(
            deserialize_zeroizing_list(&encoded_empty)
                .expect("decode empty")
                .is_empty()
        );

        let items = vec![
            Zeroizing::new(Vec::new()),
            Zeroizing::new(b"alpha".to_vec()),
            Zeroizing::new(vec![0u8, 127, 255]),
        ];
        let encoded = serialize_zeroizing_list(&items).expect("encode");
        assert_eq!(encoded.len(), encoded.capacity());
        let decoded = deserialize_zeroizing_list(&encoded).expect("decode");
        assert_eq!(decoded.len(), items.len());
        for (got, want) in decoded.iter().zip(items.iter()) {
            assert_eq!(got.len(), got.capacity());
            assert_eq!(got.as_slice(), want.as_slice());
        }

        // Malformed lists fail closed with Serialization error.
        for bad in [
            b"[[1,2],\"bad\"]".as_slice(),
            b"[[1,2],[300]]".as_slice(),
            b"{\"not\":\"a list\"}".as_slice(),
            b"[[1,2]] trailing".as_slice(),
        ] {
            let bad_buf = Zeroizing::new(bad.to_vec());
            assert_eq!(
                deserialize_zeroizing_list(&bad_buf).unwrap_err(),
                ZeroizingStorageError::Serialization
            );
        }

        // append and remove_item keep stored list buffers exactly pre-sized and round-trip.
        let storage = ZeroizingStorage::default();
        let key = b"list-key".to_vec();
        let storage_key = build_storage_key::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key.clone());
        let item_a = to_zeroizing_json(&tb(b"item-a")).expect("a");
        let item_b = to_zeroizing_json(&tb(b"item-b")).expect("b");
        let item_c = to_zeroizing_json(&tb(b"item-c")).expect("c");

        storage
            .append::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key.clone(), item_a.clone())
            .expect("append a");
        storage
            .append::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key.clone(), item_b.clone())
            .expect("append b");
        storage
            .append::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key.clone(), item_c.clone())
            .expect("append c");

        {
            let values = storage.values.read().expect("lock");
            let raw = values.get(&storage_key).expect("list present");
            assert_eq!(raw.len(), raw.capacity());
        }
        assert_eq!(
            storage
                .read_list::<CURRENT_VERSION, TestBytes>(OWN_LEAF_NODES_LABEL, key.clone())
                .expect("read list"),
            vec![tb(b"item-a"), tb(b"item-b"), tb(b"item-c")]
        );

        storage
            .remove_item::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key.clone(), &item_b)
            .expect("remove b");
        {
            let values = storage.values.read().expect("lock");
            let raw = values.get(&storage_key).expect("list present");
            assert_eq!(raw.len(), raw.capacity());
        }
        assert_eq!(
            storage
                .read_list::<CURRENT_VERSION, TestBytes>(OWN_LEAF_NODES_LABEL, key.clone())
                .expect("read list after remove"),
            vec![tb(b"item-a"), tb(b"item-c")]
        );

        storage
            .remove_item::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key.clone(), &item_a)
            .expect("remove a");
        storage
            .remove_item::<CURRENT_VERSION>(OWN_LEAF_NODES_LABEL, key, &item_c)
            .expect("remove c");
        assert_eq!(entry_count(&storage), 0);
    }
}
