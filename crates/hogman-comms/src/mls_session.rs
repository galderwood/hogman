//! RFC 9420 MLS session management, authorization enforcement, and encrypted
//! local state persistence for Hogman `COMMS`.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Cursor, Write};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hogman_dag::crypto::{Ed25519PublicKey, Ed25519SecretKey, GroupId};
use openmls::prelude::{
    AddProposal, Extensions, GroupContext, KeyPackage, KeyPackageIn, LeafNode, LeafNodeIndex,
    MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    OpenMlsProvider, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProcessedWelcome,
    Proposal, ProtocolMessage, ProtocolVersion, RemoveProposal, Sender, StagedCommit,
    tls_codec::Deserialize as _, tls_codec::Serialize as _,
};
use openmls_traits::storage::StorageProvider;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use serde_bytes::Bytes;
use zeroize::Zeroizing;

use crate::crypto_provider::AwsLcOpenMlsProvider;
use crate::envelope::{CommsMessage, MlsRoomId, derive_mls_room_id};
use crate::identity::{
    CommsAuthority, CommsCredential, Layer0DeviceSigner, RoomScope, encode_room_scope,
};
use crate::storage::{StorageEntries, ZeroizingStorage, encode_storage_id};
use crate::{
    COMMS_CIPHERSUITE, COMMS_PROTOCOL_VERSION, COMMS_STATE_AAD_DOMAIN, COMMS_STATE_KEY_CONTEXT,
    CommsError, MAX_COMMS_ROOM_DEVICES, MAX_LOCAL_STATE_BYTES, Result,
};

/// Maximum number of past epoch secrets retained for out-of-order message decryption.
const MAX_PAST_EPOCHS: usize = 4;

/// Maximum number of pending MLS proposals accepted within a single epoch.
pub const MAX_PENDING_PROPOSALS_PER_EPOCH: usize = 64;

/// Maximum total serialized byte budget for pending MLS proposals within a single epoch (1 MiB).
pub const MAX_PENDING_PROPOSAL_BYTES: usize = 1024 * 1024;

/// Length of the 2-byte big-endian state format version prefix.
const STATE_VERSION_LEN: usize = 2;

/// Length of the 8-byte big-endian state generation counter prefix.
const STATE_GENERATION_LEN: usize = 8;

/// Length of the XChaCha20-Poly1305 nonce in bytes.
const STATE_NONCE_LEN: usize = 24;

/// Length of the Poly1305 authentication tag in bytes.
const STATE_TAG_LEN: usize = 16;

/// Combined byte length of `[version(2) || generation(8) || nonce(24)]` header.
const STATE_HEADER_LEN: usize = STATE_VERSION_LEN + STATE_GENERATION_LEN + STATE_NONCE_LEN;

/// An active or inactive RFC 9420 MLS room bound to a Hogman [`MlsRoomId`] and [`RoomScope`].
pub struct CommsGroup {
    mls: MlsGroup,
    room_id: MlsRoomId,
    scope: RoomScope,
    last_generation: u64,
    pending_proposal_bytes: usize,
}

impl fmt::Debug for CommsGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommsGroup")
            .field("room_id", &self.room_id)
            .field("scope", &self.scope)
            .field("last_generation", &self.last_generation)
            .field("epoch", &self.epoch())
            .field("member_count", &self.member_count())
            .finish_non_exhaustive()
    }
}

impl CommsGroup {
    /// Returns the immutable 32-byte MLS room identifier.
    #[inline]
    pub fn room_id(&self) -> MlsRoomId {
        self.room_id
    }

    /// Returns the authorization scope enforced for this room.
    #[inline]
    pub fn scope(&self) -> &RoomScope {
        &self.scope
    }

    /// Returns the highest state snapshot generation exported or loaded for this room.
    #[inline]
    pub fn last_generation(&self) -> u64 {
        self.last_generation
    }

    /// Returns the current MLS epoch number.
    #[inline]
    pub fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    /// Returns the number of active member leaves in this group.
    #[inline]
    pub fn member_count(&self) -> usize {
        self.mls.members().count()
    }

    /// Returns this engine's leaf index in the group's ratchet tree.
    #[inline]
    pub fn own_leaf_index(&self) -> LeafNodeIndex {
        self.mls.own_leaf_index()
    }

    /// Decodes and returns all current members' `(leaf_index, credential)` pairs.
    ///
    /// Fails closed if any member leaf carries an invalid [`CommsCredential`].
    pub fn members(&self) -> Result<Vec<(LeafNodeIndex, CommsCredential)>> {
        let mut out = Vec::new();
        for member in self.mls.members() {
            let cred = CommsCredential::from_openmls_credential(&member.credential)?;
            out.push((member.index, cred));
        }
        Ok(out)
    }
}

/// Output produced when adding an authorized peer device to a [`CommsGroup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddMemberBundle {
    pub commit_tls: Vec<u8>,
    pub welcome_tls: Vec<u8>,
    pub new_epoch: u64,
}

/// Event yielded after decrypting and authorizing an incoming MLS `PrivateMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessedCommsEvent {
    Message {
        sender: CommsCredential,
        message: CommsMessage,
    },
    EpochAdvanced {
        new_epoch: u64,
        added: Vec<CommsCredential>,
        removed: Vec<CommsCredential>,
    },
    ProposalQueued {
        sender: CommsCredential,
    },
}

/// Stateful MLS engine anchored to a single device's Layer-0 per-pen transport key.
///
/// Each engine holds at most one active `COMMS` room so encrypted local state
/// snapshots stay strictly isolated per room.
///
/// Late application messages sent by removed leaves are dropped fail-closed in
/// [`Self::process_incoming`], even if their epoch still falls within
/// `MAX_PAST_EPOCHS`.
pub struct CommsMlsEngine {
    provider: AwsLcOpenMlsProvider,
    signer: Layer0DeviceSigner,
}

impl fmt::Debug for CommsMlsEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommsMlsEngine")
            .field("group_id", &self.group_id())
            .field("device_pubkey", &self.device_pubkey())
            .finish_non_exhaustive()
    }
}

impl CommsMlsEngine {
    /// Creates a new MLS engine with an empty zeroizing in-memory OpenMLS store.
    pub fn new(group_id: GroupId, sk_transport: Ed25519SecretKey) -> Self {
        let provider = AwsLcOpenMlsProvider::with_storage(ZeroizingStorage::default());
        let signer = Layer0DeviceSigner::new(group_id, sk_transport);
        Self { provider, signer }
    }

    /// Returns this device's per-pen Ed25519 public key.
    #[inline]
    pub fn device_pubkey(&self) -> Ed25519PublicKey {
        self.signer.device_pubkey()
    }

    /// Returns the Layer-0 pen `GroupId` this engine belongs to.
    #[inline]
    pub fn group_id(&self) -> GroupId {
        self.signer.group_id()
    }

    /// Returns this engine's canonical [`CommsCredential`].
    #[inline]
    pub fn credential(&self) -> CommsCredential {
        self.signer.credential()
    }

    /// Generates a fresh MLS `KeyPackage` bound to this engine's credential and
    /// stores its private key material in the engine's OpenMLS provider storage.
    ///
    /// Fails closed once this engine is bound to a room so unused `KeyPackage`
    /// material cannot accumulate in memory.
    pub fn generate_key_package(&self) -> Result<Vec<u8>> {
        self.ensure_unbound_engine()?;
        let bundle = KeyPackage::builder()
            .build(
                COMMS_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.signer.credential_with_key(),
            )
            .map_err(|_| CommsError::Mls("generate MLS KeyPackage failed".to_owned()))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| CommsError::Mls("serialize MLS KeyPackage failed".to_owned()))
    }

    /// Removes unused `KeyPackage` entries and any `EncryptionKeyPair` not
    /// owned by `group` from this engine's zeroizing OpenMLS storage.
    pub fn prune_unused_key_packages(&self, group: &CommsGroup) -> Result<usize> {
        prune_unused_key_packages_for_mls(&self.provider, &group.mls)
    }

    /// Deserializes (rejecting trailing bytes), cryptographically validates, and
    /// authorizes a peer's TLS-encoded `KeyPackage` for `scope`.
    pub fn validate_key_package(
        &self,
        key_package_tls: &[u8],
        scope: &RoomScope,
        authority: &dyn CommsAuthority,
    ) -> Result<(KeyPackage, CommsCredential)> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(key_package_tls)
            .map_err(|_| CommsError::Mls("invalid MLS KeyPackage TLS encoding".to_owned()))?;
        let kp = kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| CommsError::Mls("MLS KeyPackage validation failed".to_owned()))?;
        let cred = validate_key_package_policy(&kp, scope, authority)?;
        Ok((kp, cred))
    }

    /// Creates a new MLS room with this engine as the sole initial member,
    /// deriving the immutable [`MlsRoomId`] from `(context_id, room_salt, &scope)`.
    ///
    /// Fails closed if this engine is already bound to a room, and prunes any
    /// unused pre-bind `KeyPackage` entries immediately after creation.
    pub fn create_room(
        &self,
        context_id: &[u8],
        room_salt: &[u8; 32],
        scope: RoomScope,
        authority: &dyn CommsAuthority,
    ) -> Result<CommsGroup> {
        self.ensure_unbound_engine()?;
        self.verify_self_authorized(&scope, authority)?;
        let room_id = derive_mls_room_id(context_id, room_salt, &scope)?;
        let config = create_config();
        let mls_group_id = openmls::group::GroupId::from_slice(room_id.as_bytes());
        let mls = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            mls_group_id,
            self.signer.credential_with_key(),
        )
        .map_err(|_| CommsError::Mls("create MLS room failed".to_owned()))?;
        prune_unused_key_packages_for_mls(&self.provider, &mls)?;
        Ok(CommsGroup {
            mls,
            room_id,
            scope,
            last_generation: 0,
            pending_proposal_bytes: 0,
        })
    }

    /// Validates, adds, and commits a new authorized device into `group`.
    ///
    /// Fails closed if the local device or any existing member leaf is no longer
    /// authorized by `authority`.
    pub fn add_member(
        &self,
        group: &mut CommsGroup,
        key_package_tls: &[u8],
        authority: &dyn CommsAuthority,
    ) -> Result<AddMemberBundle> {
        self.verify_self_authorized(&group.scope, authority)?;
        verify_all_members_authorized(&group.mls, &group.scope, authority)?;
        if group.mls.members().count() >= MAX_COMMS_ROOM_DEVICES {
            return Err(CommsError::RoomFull);
        }
        let (key_package, _cred) =
            self.validate_key_package(key_package_tls, &group.scope, authority)?;
        let bundle = group
            .mls
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds([key_package])
            .load_psks(self.provider.storage())
            .map_err(|_| CommsError::Mls("MLS commit preparation failed".to_owned()))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(|_| CommsError::Mls("build add MLS member commit failed".to_owned()))?
            .stage_commit(&self.provider)
            .map_err(|_| CommsError::Mls("stage add MLS member commit failed".to_owned()))?;
        let (commit_msg, welcome_opt, _group_info) = bundle.into_messages();
        let Some(welcome_msg) = welcome_opt else {
            let _ = group.mls.clear_pending_commit(self.provider.storage());
            return Err(CommsError::Mls(
                "add MLS commit did not produce a Welcome message".to_owned(),
            ));
        };
        group
            .mls
            .merge_pending_commit(&self.provider)
            .map_err(|_| CommsError::Mls("merge pending add commit failed".to_owned()))?;
        group.pending_proposal_bytes = 0;
        let commit_tls = commit_msg
            .tls_serialize_detached()
            .map_err(|_| CommsError::Mls("serialize MLS commit failed".to_owned()))?;
        let welcome_tls = welcome_msg
            .tls_serialize_detached()
            .map_err(|_| CommsError::Mls("serialize MLS welcome failed".to_owned()))?;
        Ok(AddMemberBundle {
            commit_tls,
            welcome_tls,
            new_epoch: group.epoch(),
        })
    }

    /// Joins an existing MLS room from a TLS-encoded `Welcome` message after
    /// deriving the expected [`MlsRoomId`] from `(context_id, room_salt, &scope)`
    /// and verifying single-room engine isolation, room ID, ciphersuite,
    /// capacity, and every member leaf against `authority`.
    ///
    /// Prunes any unused pre-join `KeyPackage` entries immediately after
    /// finalizing the joined group.
    pub fn join_from_welcome(
        &self,
        welcome_tls: &[u8],
        context_id: &[u8],
        room_salt: &[u8; 32],
        scope: RoomScope,
        authority: &dyn CommsAuthority,
    ) -> Result<CommsGroup> {
        self.ensure_unbound_engine()?;
        self.verify_self_authorized(&scope, authority)?;
        let expected_room_id = derive_mls_room_id(context_id, room_salt, &scope)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_tls)
            .map_err(|_| CommsError::Mls("invalid MLS Welcome TLS encoding".to_owned()))?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => {
                return Err(CommsError::Mls(
                    "expected MLS Welcome message body".to_owned(),
                ));
            }
        };
        // Check ciphersuite before consuming the matching local KeyPackage.
        if welcome.ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Mls(
                "unsupported MLS Welcome ciphersuite".to_owned(),
            ));
        }

        let processed = ProcessedWelcome::new_from_welcome(&self.provider, &join_config(), welcome)
            .map_err(|_| CommsError::Mls("process MLS Welcome failed".to_owned()))?;
        if !processed.psks().is_empty() {
            return Err(CommsError::Mls(
                "MLS Welcome with pre-shared keys is forbidden".to_owned(),
            ));
        }
        let staged = processed
            .into_staged_welcome(&self.provider, None)
            .map_err(|_| CommsError::Mls("stage MLS Welcome failed".to_owned()))?;

        if staged.group_context().group_id().as_slice() != expected_room_id.as_bytes() {
            return Err(CommsError::Mls(
                "MLS Welcome group_id does not match expected room_id".to_owned(),
            ));
        }
        if staged.group_context().ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Mls(
                "unsupported MLS Welcome group ciphersuite".to_owned(),
            ));
        }
        validate_group_context_extensions(staged.group_context().extensions())?;

        let mut member_count = 0usize;
        for member in staged.members() {
            member_count += 1;
            if member_count > MAX_COMMS_ROOM_DEVICES {
                return Err(CommsError::RoomFull);
            }
            let cred = CommsCredential::from_openmls_credential(&member.credential)?;
            authority.verify_peer_authorized(&cred, &member.signature_key, &scope)?;
        }

        let mls = staged
            .into_group(&self.provider)
            .map_err(|_| CommsError::Mls("finalize MLS group from Welcome failed".to_owned()))?;
        prune_unused_key_packages_for_mls(&self.provider, &mls)?;

        Ok(CommsGroup {
            mls,
            room_id: expected_room_id,
            scope,
            last_generation: 0,
            pending_proposal_bytes: 0,
        })
    }

    /// Encrypts a canonical [`CommsMessage`] as an MLS `PrivateMessage`.
    ///
    /// Fails closed if the local device or any current room member leaf is no
    /// longer authorized by `authority`.
    pub fn encrypt_message(
        &self,
        group: &mut CommsGroup,
        msg: &CommsMessage,
        authority: &dyn CommsAuthority,
    ) -> Result<Vec<u8>> {
        self.verify_self_authorized(&group.scope, authority)?;
        verify_all_members_authorized(&group.mls, &group.scope, authority)?;
        let plaintext = Zeroizing::new(msg.encode_canonical()?);
        let mls_out = group
            .mls
            .create_message(&self.provider, &self.signer, plaintext.as_slice())
            .map_err(|_| CommsError::Mls("create MLS application message failed".to_owned()))?;
        mls_out
            .tls_serialize_detached()
            .map_err(|_| CommsError::Mls("serialize MLS application message failed".to_owned()))
    }

    /// Processes an incoming MLS `PrivateMessage` frame, strictly enforcing
    /// ciphertext framing, room ID binding, and Layer-0 authority checks before
    /// decoding payloads or mutating group state.
    ///
    /// Late application messages from removed leaves are dropped fail-closed,
    /// even when their epoch is still retained within `MAX_PAST_EPOCHS`.
    pub fn process_incoming(
        &self,
        group: &mut CommsGroup,
        mls_bytes: &[u8],
        authority: &dyn CommsAuthority,
    ) -> Result<ProcessedCommsEvent> {
        self.verify_self_authorized(&group.scope, authority)?;

        let msg_in = MlsMessageIn::tls_deserialize_exact(mls_bytes)
            .map_err(|_| CommsError::Mls("invalid MLS message TLS encoding".to_owned()))?;
        let protocol_msg = match msg_in.extract() {
            MlsMessageBodyIn::PrivateMessage(private_msg) => {
                ProtocolMessage::PrivateMessage(private_msg)
            }
            _ => {
                return Err(CommsError::Mls(
                    "incoming MLS frame must be a PrivateMessage".to_owned(),
                ));
            }
        };

        if protocol_msg.group_id().as_slice() != group.room_id.as_bytes() {
            return Err(CommsError::Mls(
                "incoming MLS message group_id does not match room_id".to_owned(),
            ));
        }

        let processed = group
            .mls
            .process_message(&self.provider, protocol_msg)
            .map_err(|_| CommsError::Mls("MLS message processing failed".to_owned()))?;

        let sender_leaf_index = match processed.sender() {
            Sender::Member(idx) => *idx,
            _ => {
                return Err(CommsError::Unauthorized(
                    "non-member MLS sender rejected".to_owned(),
                ));
            }
        };

        let sender_member = group
            .mls
            .member_at(sender_leaf_index)
            .ok_or_else(|| CommsError::Unauthorized("unauthorized peer".to_owned()))?;
        let sender_cred = CommsCredential::from_openmls_credential(processed.credential())?;
        let sender_leaf_cred = CommsCredential::from_openmls_credential(&sender_member.credential)?;
        if sender_cred != sender_leaf_cred {
            return Err(CommsError::Unauthorized(
                "MLS message credential does not match sender leaf credential".to_owned(),
            ));
        }
        authority.verify_peer_authorized(
            &sender_cred,
            &sender_member.signature_key,
            &group.scope,
        )?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let message = CommsMessage::decode_canonical(&app.into_bytes())?;
                Ok(ProcessedCommsEvent::Message {
                    sender: sender_cred,
                    message,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                self.process_staged_commit(group, *staged, &sender_cred, authority)
            }
            ProcessedMessageContent::ProposalMessage(queued) => {
                validate_proposal_allowed(
                    queued.proposal(),
                    queued.sender(),
                    &sender_cred,
                    group,
                    authority,
                )?;
                if group.mls.pending_proposals().count() >= MAX_PENDING_PROPOSALS_PER_EPOCH {
                    return Err(CommsError::RoomFull);
                }
                let next_pending_bytes = group
                    .pending_proposal_bytes
                    .checked_add(mls_bytes.len())
                    .filter(|&b| b <= MAX_PENDING_PROPOSAL_BYTES)
                    .ok_or_else(|| {
                        CommsError::InvalidMessage(
                            "pending proposal byte budget exceeded".to_owned(),
                        )
                    })?;
                group
                    .mls
                    .store_pending_proposal(self.provider.storage(), *queued)
                    .map_err(|_| CommsError::Mls("store pending MLS proposal failed".to_owned()))?;
                group.pending_proposal_bytes = next_pending_bytes;
                Ok(ProcessedCommsEvent::ProposalQueued {
                    sender: sender_cred,
                })
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => Err(
                CommsError::Unauthorized("external join proposals are forbidden".to_owned()),
            ),
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => Err(CommsError::Mls(
                "unexpected self-authored MLS message".to_owned(),
            )),
        }
    }

    /// Commits removals for every non-self member leaf whose credential fails to
    /// decode or is no longer authorized by `authority`.
    ///
    /// Returns `Ok(None)` when all other members remain authorized.
    pub fn remove_unauthorized_members(
        &self,
        group: &mut CommsGroup,
        authority: &dyn CommsAuthority,
    ) -> Result<Option<Vec<u8>>> {
        self.verify_self_authorized(&group.scope, authority)?;
        let own_leaf = group.mls.own_leaf_index();
        let mut to_remove = Vec::new();
        for member in group.mls.members() {
            if member.index == own_leaf {
                continue;
            }
            let authorized = match CommsCredential::from_openmls_credential(&member.credential) {
                Ok(cred) => authority
                    .verify_peer_authorized(&cred, &member.signature_key, &group.scope)
                    .is_ok(),
                Err(_) => false,
            };
            if !authorized {
                to_remove.push(member.index);
            }
        }
        if to_remove.is_empty() {
            return Ok(None);
        }

        let bundle = group
            .mls
            .commit_builder()
            .consume_proposal_store(false)
            .propose_removals(to_remove)
            .load_psks(self.provider.storage())
            .map_err(|_| CommsError::Mls("MLS commit preparation failed".to_owned()))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(|_| CommsError::Mls("build remove MLS members commit failed".to_owned()))?
            .stage_commit(&self.provider)
            .map_err(|_| CommsError::Mls("stage remove MLS members commit failed".to_owned()))?;
        let (commit_msg, welcome_opt, _group_info) = bundle.into_messages();
        if welcome_opt.is_some() {
            let _ = group.mls.clear_pending_commit(self.provider.storage());
            return Err(CommsError::Mls(
                "remove MLS commit unexpectedly produced a Welcome message".to_owned(),
            ));
        }
        group
            .mls
            .merge_pending_commit(&self.provider)
            .map_err(|_| CommsError::Mls("merge pending remove commit failed".to_owned()))?;
        group.pending_proposal_bytes = 0;
        let commit_tls = commit_msg
            .tls_serialize_detached()
            .map_err(|_| CommsError::Mls("serialize MLS remove commit failed".to_owned()))?;
        Ok(Some(commit_tls))
    }

    /// Deterministically serializes and encrypts `group`'s single-group OpenMLS
    /// storage using a BLAKE3-derived key and AAD bound to
    /// `(sk_transport, group_id, room_id, scope, next_generation)`.
    ///
    /// Wire format:
    /// `[version(2 BE) || generation(8 BE) || nonce(24) || xchacha20poly1305_ciphertext_with_tag]`.
    ///
    /// # Isolation & anti-rollback
    ///
    /// `group.last_generation` is incremented monotonically on each successful
    /// export using checked addition, and the returned `(blob, next_generation)`
    /// carries that generation inside both the header and AEAD AAD. `KeyPackage`
    /// and `Psk` entries are never exported.
    ///
    /// **Caller persistence contract:** The caller's persistent state store
    /// (PR 2c daemon/CLI) MUST atomically persist the per-room `last_generation`
    /// high-water mark alongside the state blob.
    pub fn export_encrypted_storage(&self, group: &mut CommsGroup) -> Result<(Vec<u8>, u64)> {
        let next_gen = group
            .last_generation
            .checked_add(1)
            .ok_or_else(|| CommsError::Storage("state generation overflow".to_owned()))?;

        let room_id = group.room_id;
        let mls_group_id = openmls::group::GroupId::from_slice(room_id.as_bytes());
        let mls = MlsGroup::load(self.provider.storage(), &mls_group_id)
            .map_err(|_| CommsError::Storage("load MLS group failed".to_owned()))?
            .ok_or_else(|| {
                CommsError::Storage("MLS storage does not contain expected room".to_owned())
            })?;
        if mls.group_id().as_slice() != room_id.as_bytes() {
            return Err(CommsError::Storage(
                "loaded MLS group_id does not match expected room_id".to_owned(),
            ));
        }
        if mls.ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Storage(
                "loaded MLS group ciphersuite mismatch".to_owned(),
            ));
        }
        validate_group_context_extensions(mls.extensions())?;

        let allowed_enc_keys = collect_allowed_enc_keys(&self.provider, &mls)?;

        // `Layer0DeviceSigner` keeps the Ed25519 signing key outside OpenMLS
        // storage, so no `SignatureKeyPair` entries should ever be exported.
        let exported = self
            .provider
            .storage()
            .export_single_group(&mls_group_id, &allowed_enc_keys, None)
            .map_err(|_| CommsError::Storage("export MLS group storage failed".to_owned()))?;

        let plaintext = encode_storage_entries(exported)?;

        let max_plaintext = MAX_LOCAL_STATE_BYTES.saturating_sub(STATE_HEADER_LEN + STATE_TAG_LEN);
        if plaintext.len() > max_plaintext {
            return Err(CommsError::Storage(
                "serialized MLS state exceeds maximum allowed size".to_owned(),
            ));
        }

        let key = derive_state_key(
            self.signer.sk_transport(),
            &self.group_id(),
            &room_id,
            &group.scope,
        )?;
        let aad = state_aad(&self.group_id(), &room_id, &group.scope, next_gen)?;
        let mut nonce = [0u8; STATE_NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| CommsError::Crypto("CSPRNG nonce generation failed".to_owned()))?;

        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| CommsError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CommsError::Crypto("MLS state AEAD encryption failed".to_owned()))?;

        let total_len = STATE_HEADER_LEN
            .checked_add(ciphertext.len())
            .ok_or_else(|| CommsError::Storage("encrypted MLS state size overflow".to_owned()))?;
        if total_len > MAX_LOCAL_STATE_BYTES {
            return Err(CommsError::Storage(
                "encrypted MLS state exceeds maximum allowed size".to_owned(),
            ));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&COMMS_PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&next_gen.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        group.last_generation = next_gen;
        Ok((out, next_gen))
    }

    /// Decrypts and restores an MLS engine, [`CommsGroup`], and authenticated
    /// state `generation` strictly newer than `min_generation`
    /// (`generation > min_generation`).
    ///
    /// Derives `expected_room_id` from `(context_id, room_salt, &scope)` and
    /// runs AEAD decryption before checking `generation > min_generation`,
    /// ensuring tampered headers fail authentication rather than bypassing
    /// rollback protection. For same-generation crash-restart recovery, use
    /// [`Self::reload_current_encrypted_storage`].
    ///
    /// **Caller persistence contract:** The caller's persistent state store
    /// (PR 2c daemon/CLI) MUST atomically persist the per-room `last_generation`
    /// high-water mark alongside the state blob.
    #[allow(clippy::too_many_arguments)]
    pub fn import_encrypted_storage(
        local_device_secret: &Ed25519SecretKey,
        group_id: GroupId,
        context_id: &[u8],
        room_salt: &[u8; 32],
        scope: RoomScope,
        min_generation: u64,
        authority: &dyn CommsAuthority,
        blob: &[u8],
    ) -> Result<(Self, CommsGroup, u64)> {
        let expected_room_id = derive_mls_room_id(context_id, room_salt, &scope)?;
        import_encrypted_storage_inner(
            local_device_secret,
            group_id,
            expected_room_id,
            scope,
            authority,
            blob,
            |generation| {
                if generation <= min_generation {
                    return Err(CommsError::Storage(
                        "encrypted MLS state rollback rejected".to_owned(),
                    ));
                }
                Ok(())
            },
        )
    }

    /// Decrypts and restores the exact current persisted snapshot after a crash
    /// or restart, requiring `expected_generation >= 1` and
    /// `generation == expected_generation` after AEAD verification.
    ///
    /// Derives `expected_room_id` from `(context_id, room_salt, &scope)` and
    /// enforces single-group isolation and local device authorization.
    ///
    /// **Caller persistence contract:** The caller's persistent state store
    /// (PR 2c daemon/CLI) MUST atomically persist the per-room `last_generation`
    /// high-water mark alongside the state blob.
    #[allow(clippy::too_many_arguments)]
    pub fn reload_current_encrypted_storage(
        local_device_secret: &Ed25519SecretKey,
        group_id: GroupId,
        context_id: &[u8],
        room_salt: &[u8; 32],
        scope: RoomScope,
        expected_generation: u64,
        authority: &dyn CommsAuthority,
        blob: &[u8],
    ) -> Result<(Self, CommsGroup)> {
        if expected_generation == 0 {
            return Err(CommsError::Storage(
                "encrypted MLS state generation mismatch".to_owned(),
            ));
        }
        let expected_room_id = derive_mls_room_id(context_id, room_salt, &scope)?;
        let (engine, group, _gen) = import_encrypted_storage_inner(
            local_device_secret,
            group_id,
            expected_room_id,
            scope,
            authority,
            blob,
            |generation| {
                if generation != expected_generation {
                    return Err(CommsError::Storage(
                        "encrypted MLS state generation mismatch".to_owned(),
                    ));
                }
                Ok(())
            },
        )?;
        Ok((engine, group))
    }

    fn ensure_unbound_engine(&self) -> Result<()> {
        let has_group = self
            .provider
            .storage()
            .has_any_group()
            .map_err(|_| CommsError::Storage("MLS storage check failed".to_owned()))?;
        if has_group {
            return Err(CommsError::Storage(
                "engine already bound to a COMMS room".to_owned(),
            ));
        }
        Ok(())
    }

    fn verify_self_authorized(
        &self,
        scope: &RoomScope,
        authority: &dyn CommsAuthority,
    ) -> Result<()> {
        let cred = self.credential();
        let pk = self.device_pubkey();
        authority.verify_peer_authorized(&cred, pk.as_bytes(), scope)
    }

    fn process_staged_commit(
        &self,
        group: &mut CommsGroup,
        staged: StagedCommit,
        commit_sender_cred: &CommsCredential,
        authority: &dyn CommsAuthority,
    ) -> Result<ProcessedCommsEvent> {
        if staged.group_context().group_id().as_slice() != group.room_id.as_bytes() {
            return Err(CommsError::Mls(
                "staged commit group_id does not match room_id".to_owned(),
            ));
        }
        if staged.group_context().ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Mls(
                "unsupported staged commit ciphersuite".to_owned(),
            ));
        }
        validate_group_context_extensions(staged.group_context().extensions())?;

        let mut added = Vec::new();
        let mut removed_indices = BTreeSet::new();

        for queued in staged.queued_proposals() {
            let prop_sender_idx = match queued.sender() {
                Sender::Member(idx) => *idx,
                _ => {
                    return Err(CommsError::Unauthorized(
                        "non-member proposal sender in commit rejected".to_owned(),
                    ));
                }
            };
            let prop_sender = group
                .mls
                .member_at(prop_sender_idx)
                .ok_or_else(|| CommsError::Unauthorized("unauthorized peer".to_owned()))?;
            let prop_sender_cred =
                CommsCredential::from_openmls_credential(&prop_sender.credential)?;
            authority.verify_peer_authorized(
                &prop_sender_cred,
                &prop_sender.signature_key,
                &group.scope,
            )?;

            match queued.proposal() {
                Proposal::Add(add_prop) => {
                    let cred = validate_add_proposal(add_prop, &group.scope, authority)?;
                    added.push(cred);
                }
                Proposal::Update(update_prop) => {
                    validate_update_leaf_node(
                        update_prop.leaf_node(),
                        &prop_sender_cred,
                        &group.scope,
                        authority,
                    )?;
                }
                Proposal::Remove(remove_prop) => {
                    validate_remove_proposal(
                        remove_prop,
                        group,
                        prop_sender_idx,
                        &prop_sender_cred,
                        authority,
                    )?;
                    removed_indices.insert(remove_prop.removed());
                }
                Proposal::SelfRemove => {
                    removed_indices.insert(prop_sender_idx);
                }
                Proposal::ExternalInit(_)
                | Proposal::PreSharedKey(_)
                | Proposal::ReInit(_)
                | Proposal::GroupContextExtensions(_)
                | Proposal::Custom(_) => {
                    return Err(CommsError::Mls(
                        "disallowed MLS proposal type in commit".to_owned(),
                    ));
                }
            }
        }

        if let Some(leaf) = staged.update_path_leaf_node() {
            validate_update_leaf_node(leaf, commit_sender_cred, &group.scope, authority)?;
        }

        let mut removed = Vec::with_capacity(removed_indices.len());
        for idx in removed_indices {
            if let Some(member) = group.mls.member_at(idx) {
                let cred = CommsCredential::from_openmls_credential(&member.credential)?;
                removed.push(cred);
            }
        }

        let current_count = group.mls.members().count();
        let post_commit_count = current_count
            .saturating_sub(removed.len())
            .checked_add(added.len())
            .ok_or(CommsError::RoomFull)?;
        if post_commit_count > MAX_COMMS_ROOM_DEVICES {
            return Err(CommsError::RoomFull);
        }

        let new_epoch = staged.epoch().as_u64();
        group
            .mls
            .merge_staged_commit(&self.provider, staged)
            .map_err(|_| CommsError::Mls("MLS commit validation failed".to_owned()))?;
        group.pending_proposal_bytes = 0;

        Ok(ProcessedCommsEvent::EpochAdvanced {
            new_epoch,
            added,
            removed,
        })
    }
}

fn import_encrypted_storage_inner(
    local_device_secret: &Ed25519SecretKey,
    group_id: GroupId,
    room_id: MlsRoomId,
    scope: RoomScope,
    authority: &dyn CommsAuthority,
    blob: &[u8],
    check_generation: impl FnOnce(u64) -> Result<()>,
) -> Result<(CommsMlsEngine, CommsGroup, u64)> {
    if blob.len() > MAX_LOCAL_STATE_BYTES {
        return Err(CommsError::Storage(
            "encrypted MLS state exceeds maximum allowed size".to_owned(),
        ));
    }
    if blob.len() < STATE_HEADER_LEN + STATE_TAG_LEN {
        return Err(CommsError::Storage(
            "encrypted MLS state blob is truncated".to_owned(),
        ));
    }
    let version = u16::from_be_bytes([blob[0], blob[1]]);
    if version != COMMS_PROTOCOL_VERSION {
        return Err(CommsError::Storage(
            "unsupported encrypted MLS state version".to_owned(),
        ));
    }

    let gen_end = STATE_VERSION_LEN + STATE_GENERATION_LEN;
    let gen_bytes: [u8; STATE_GENERATION_LEN] = blob[STATE_VERSION_LEN..gen_end]
        .try_into()
        .map_err(|_| CommsError::Storage("invalid state generation length".to_owned()))?;
    let generation = u64::from_be_bytes(gen_bytes);
    let nonce: [u8; STATE_NONCE_LEN] = blob[gen_end..STATE_HEADER_LEN]
        .try_into()
        .map_err(|_| CommsError::Storage("invalid state nonce length".to_owned()))?;
    let ciphertext = &blob[STATE_HEADER_LEN..];

    let key = derive_state_key(local_device_secret, &group_id, &room_id, &scope)?;
    let aad = state_aad(&group_id, &room_id, &scope, generation)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| CommsError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CommsError::Storage("MLS state AEAD decryption failed".to_owned()))?,
    );

    check_generation(generation)?;

    let entries = decode_storage_entries(plaintext.as_slice())?;
    let mls_group_id = openmls::group::GroupId::from_slice(room_id.as_bytes());
    let storage = ZeroizingStorage::from_single_group_entries(entries, &mls_group_id)
        .map_err(|_| CommsError::Storage("invalid MLS state snapshot".to_owned()))?;
    let provider = AwsLcOpenMlsProvider::with_storage(storage);
    let mls = MlsGroup::load(provider.storage(), &mls_group_id)
        .map_err(|_| CommsError::Storage("load MLS group failed".to_owned()))?
        .ok_or_else(|| {
            CommsError::Storage("encrypted MLS state does not contain expected room".to_owned())
        })?;

    if mls.group_id().as_slice() != room_id.as_bytes() {
        return Err(CommsError::Storage(
            "loaded MLS group_id does not match expected room_id".to_owned(),
        ));
    }
    if mls.ciphersuite() != COMMS_CIPHERSUITE {
        return Err(CommsError::Storage(
            "loaded MLS group ciphersuite mismatch".to_owned(),
        ));
    }
    validate_group_context_extensions(mls.extensions())?;
    let pending_proposal_bytes = compute_pending_proposal_bytes(&mls)?;

    let signer = Layer0DeviceSigner::new(group_id, local_device_secret.clone());
    let engine = CommsMlsEngine { provider, signer };
    engine.verify_self_authorized(&scope, authority)?;
    let group = CommsGroup {
        mls,
        room_id,
        scope,
        last_generation: generation,
        pending_proposal_bytes,
    };
    Ok((engine, group, generation))
}

fn collect_allowed_enc_keys(
    provider: &AwsLcOpenMlsProvider,
    mls: &MlsGroup,
) -> Result<BTreeSet<Vec<u8>>> {
    let mut allowed_enc_keys = BTreeSet::new();
    if let Some(own_leaf) = mls.own_leaf() {
        allowed_enc_keys.insert(
            encode_storage_id(own_leaf.encryption_key())
                .map_err(|_| CommsError::Storage("encode MLS key identifier failed".to_owned()))?,
        );
    }
    let own_leaves: Vec<LeafNode> = provider
        .storage()
        .own_leaf_nodes(mls.group_id())
        .map_err(|_| CommsError::Storage("read MLS own leaf nodes failed".to_owned()))?;
    for leaf in &own_leaves {
        allowed_enc_keys.insert(
            encode_storage_id(leaf.encryption_key())
                .map_err(|_| CommsError::Storage("encode MLS key identifier failed".to_owned()))?,
        );
    }
    Ok(allowed_enc_keys)
}

fn prune_unused_key_packages_for_mls(
    provider: &AwsLcOpenMlsProvider,
    mls: &MlsGroup,
) -> Result<usize> {
    let keep_enc_keys = collect_allowed_enc_keys(provider, mls)?;
    provider
        .storage()
        .prune_unused_key_packages(&keep_enc_keys)
        .map_err(|_| CommsError::Storage("prune unused MLS KeyPackages failed".to_owned()))
}

fn compute_pending_proposal_bytes(mls: &MlsGroup) -> Result<usize> {
    let mut total = 0usize;
    for queued in mls.pending_proposals() {
        let len = queued
            .proposal()
            .tls_serialize_detached()
            .map_err(|_| CommsError::Storage("serialize pending MLS proposal failed".to_owned()))?
            .len();
        total = total
            .checked_add(len)
            .filter(|&b| b <= MAX_PENDING_PROPOSAL_BYTES)
            .ok_or_else(|| {
                CommsError::Storage("pending proposal byte budget exceeded".to_owned())
            })?;
    }
    Ok(total)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(COMMS_CIPHERSUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(0)
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(0)
        .build()
}

fn verify_all_members_authorized(
    mls: &MlsGroup,
    scope: &RoomScope,
    authority: &dyn CommsAuthority,
) -> Result<()> {
    for member in mls.members() {
        let cred = CommsCredential::from_openmls_credential(&member.credential)?;
        authority.verify_peer_authorized(&cred, member.signature_key.as_slice(), scope)?;
    }
    Ok(())
}

fn validate_key_package_policy(
    kp: &KeyPackage,
    scope: &RoomScope,
    authority: &dyn CommsAuthority,
) -> Result<CommsCredential> {
    if kp.ciphersuite() != COMMS_CIPHERSUITE {
        return Err(CommsError::Mls(
            "unsupported MLS KeyPackage ciphersuite".to_owned(),
        ));
    }
    if kp.extensions().iter().next().is_some() {
        return Err(CommsError::Mls(
            "MLS KeyPackage extensions are forbidden".to_owned(),
        ));
    }
    if kp.leaf_node().extensions().iter().next().is_some() {
        return Err(CommsError::Mls(
            "MLS LeafNode extensions are forbidden".to_owned(),
        ));
    }
    if kp.last_resort() {
        return Err(CommsError::Mls(
            "last-resort MLS KeyPackage is forbidden".to_owned(),
        ));
    }
    validate_leaf_node_authorized(kp.leaf_node(), scope, authority)
}

fn validate_leaf_node_authorized(
    leaf_node: &LeafNode,
    scope: &RoomScope,
    authority: &dyn CommsAuthority,
) -> Result<CommsCredential> {
    let cred = CommsCredential::from_openmls_credential(leaf_node.credential())?;
    authority.verify_peer_authorized(&cred, leaf_node.signature_key().as_slice(), scope)?;
    Ok(cred)
}

fn validate_add_proposal(
    add_prop: &AddProposal,
    scope: &RoomScope,
    authority: &dyn CommsAuthority,
) -> Result<CommsCredential> {
    validate_key_package_policy(add_prop.key_package(), scope, authority)
}

fn validate_group_context_extensions(extensions: &Extensions<GroupContext>) -> Result<()> {
    if extensions.iter().next().is_some() {
        return Err(CommsError::Mls(
            "MLS GroupContext extensions are forbidden".to_owned(),
        ));
    }
    Ok(())
}

fn validate_update_leaf_node(
    leaf_node: &LeafNode,
    expected_cred: &CommsCredential,
    scope: &RoomScope,
    authority: &dyn CommsAuthority,
) -> Result<()> {
    let new_cred = validate_leaf_node_authorized(leaf_node, scope, authority)?;
    if new_cred != *expected_cred {
        return Err(CommsError::Unauthorized(
            "MLS Update/UpdatePath must not substitute leaf credential identity".to_owned(),
        ));
    }
    Ok(())
}

fn validate_remove_proposal(
    remove_prop: &RemoveProposal,
    group: &CommsGroup,
    sender_leaf_index: LeafNodeIndex,
    sender_cred: &CommsCredential,
    authority: &dyn CommsAuthority,
) -> Result<()> {
    let target_idx = remove_prop.removed();
    let target = group
        .mls
        .member_at(target_idx)
        .ok_or_else(|| CommsError::Unauthorized("unauthorized peer".to_owned()))?;
    if target_idx == sender_leaf_index {
        return Ok(());
    }
    let target_cred = CommsCredential::from_openmls_credential(&target.credential)?;
    if authority
        .verify_peer_authorized(&target_cred, target.signature_key.as_slice(), &group.scope)
        .is_err()
    {
        return Ok(());
    }
    if authority.is_scope_admin(sender_cred, &group.scope) {
        return Ok(());
    }
    Err(CommsError::Unauthorized(
        "non-admin member cannot remove an authorized peer".to_owned(),
    ))
}

fn validate_proposal_allowed(
    proposal: &Proposal,
    proposal_sender: &Sender,
    sender_cred: &CommsCredential,
    group: &CommsGroup,
    authority: &dyn CommsAuthority,
) -> Result<()> {
    match proposal {
        Proposal::Add(add_prop) => {
            let _ = validate_add_proposal(add_prop, &group.scope, authority)?;
            Ok(())
        }
        Proposal::Update(update_prop) => validate_update_leaf_node(
            update_prop.leaf_node(),
            sender_cred,
            &group.scope,
            authority,
        ),
        Proposal::Remove(remove_prop) => {
            let Sender::Member(sender_leaf_index) = proposal_sender else {
                return Err(CommsError::Unauthorized(
                    "non-member proposal sender rejected".to_owned(),
                ));
            };
            validate_remove_proposal(
                remove_prop,
                group,
                *sender_leaf_index,
                sender_cred,
                authority,
            )
        }
        Proposal::SelfRemove => {
            if !matches!(proposal_sender, Sender::Member(_)) {
                return Err(CommsError::Unauthorized(
                    "non-member proposal sender rejected".to_owned(),
                ));
            }
            Ok(())
        }
        Proposal::ExternalInit(_)
        | Proposal::PreSharedKey(_)
        | Proposal::ReInit(_)
        | Proposal::GroupContextExtensions(_)
        | Proposal::Custom(_) => Err(CommsError::Mls("disallowed MLS proposal type".to_owned())),
    }
}

struct ByteCounter(usize);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "CBOR size overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ZeroizingByteBuf(Zeroizing<Vec<u8>>);

impl<'de> Deserialize<'de> for ZeroizingByteBuf {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ZeroizingByteBufVisitor;

        impl Visitor<'_> for ZeroizingByteBufVisitor {
            type Value = ZeroizingByteBuf;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
                Ok(ZeroizingByteBuf(Zeroizing::new(v.to_vec())))
            }

            fn visit_byte_buf<E: de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Self::Value, E> {
                Ok(ZeroizingByteBuf(Zeroizing::new(v)))
            }
        }

        deserializer.deserialize_byte_buf(ZeroizingByteBufVisitor)
    }
}

fn encode_storage_entries(entries: StorageEntries) -> Result<Zeroizing<Vec<u8>>> {
    let encoded: Vec<(&str, &Bytes, &Bytes)> = entries
        .iter()
        .map(|((label, key_bytes), value)| {
            (
                label.as_str(),
                Bytes::new(key_bytes.as_slice()),
                Bytes::new(value.as_slice()),
            )
        })
        .collect();
    let mut counter = ByteCounter(0);
    ciborium::ser::into_writer(&encoded, &mut counter)
        .map_err(|_| CommsError::Storage("CBOR encode MLS storage failed".to_owned()))?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(counter.0));
    ciborium::ser::into_writer(&encoded, &mut *plaintext)
        .map_err(|_| CommsError::Storage("CBOR encode MLS storage failed".to_owned()))?;
    Ok(plaintext)
}

fn decode_storage_entries(plaintext: &[u8]) -> Result<StorageEntries> {
    let mut cursor = Cursor::new(plaintext);
    let decoded: Vec<(String, serde_bytes::ByteBuf, ZeroizingByteBuf)> =
        ciborium::de::from_reader(&mut cursor)
            .map_err(|_| CommsError::Storage("CBOR decode MLS storage failed".to_owned()))?;
    if cursor.position() as usize != plaintext.len() {
        return Err(CommsError::Storage(
            "trailing bytes after CBOR MLS storage entries".to_owned(),
        ));
    }

    let mut entries = StorageEntries::new();
    let mut prev_key: Option<(String, Vec<u8>)> = None;
    for (label, key_buf, val_buf) in decoded {
        let key = (label, key_buf.into_vec());
        if let Some(prev) = &prev_key
            && key <= *prev
        {
            return Err(CommsError::Storage(
                "non-canonical MLS storage entry ordering".to_owned(),
            ));
        }
        prev_key = Some(key.clone());
        if entries.insert(key, val_buf.0).is_some() {
            return Err(CommsError::Storage(
                "duplicate MLS storage entry".to_owned(),
            ));
        }
    }
    Ok(entries)
}

fn derive_state_key(
    sk_transport: &Ed25519SecretKey,
    group_id: &GroupId,
    room_id: &MlsRoomId,
    scope: &RoomScope,
) -> Result<Zeroizing<[u8; 32]>> {
    let scope_bytes = encode_room_scope(scope)?;
    let mut input = Zeroizing::new(Vec::with_capacity(96 + scope_bytes.len()));
    input.extend_from_slice(sk_transport.as_bytes());
    input.extend_from_slice(group_id.as_bytes());
    input.extend_from_slice(room_id.as_bytes());
    input.extend_from_slice(&scope_bytes);
    Ok(Zeroizing::new(blake3::derive_key(
        COMMS_STATE_KEY_CONTEXT,
        &input,
    )))
}

fn state_aad(
    group_id: &GroupId,
    room_id: &MlsRoomId,
    scope: &RoomScope,
    generation: u64,
) -> Result<Vec<u8>> {
    let scope_bytes = encode_room_scope(scope)?;
    let mut aad = Vec::with_capacity(
        COMMS_STATE_AAD_DOMAIN.len()
            + STATE_VERSION_LEN
            + STATE_GENERATION_LEN
            + 32
            + 32
            + scope_bytes.len(),
    );
    aad.extend_from_slice(COMMS_STATE_AAD_DOMAIN);
    aad.extend_from_slice(&COMMS_PROTOCOL_VERSION.to_be_bytes());
    aad.extend_from_slice(&generation.to_be_bytes());
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(room_id.as_bytes());
    aad.extend_from_slice(&scope_bytes);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    struct AllowSetAuthority {
        allowed: HashSet<(GroupId, Ed25519PublicKey)>,
    }

    impl AllowSetAuthority {
        fn new(entries: impl IntoIterator<Item = (GroupId, Ed25519PublicKey)>) -> Self {
            Self {
                allowed: entries.into_iter().collect(),
            }
        }
    }

    impl CommsAuthority for AllowSetAuthority {
        fn verify_peer_authorized(
            &self,
            cred: &CommsCredential,
            signature_key_bytes: &[u8],
            _scope: &RoomScope,
        ) -> Result<()> {
            if signature_key_bytes != cred.device_pubkey.as_bytes() {
                return Err(CommsError::Unauthorized(
                    "signature key mismatch".to_owned(),
                ));
            }
            if !self.allowed.contains(&(cred.group_id, cred.device_pubkey)) {
                return Err(CommsError::Unauthorized("device not allowed".to_owned()));
            }
            Ok(())
        }
    }

    fn make_engine(group_id: GroupId) -> CommsMlsEngine {
        let sk = Ed25519SecretKey::generate().expect("generate key");
        CommsMlsEngine::new(group_id, sk)
    }

    #[test]
    fn room_lifecycle_encrypt_decrypt_and_storage_roundtrip() {
        let pen = GroupId::from_bytes([0x11; 32]);
        let salt = [0x22; 32];
        let scope = RoomScope::PenWide;

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let bob_sk = Ed25519SecretKey::generate().expect("bob key");
        let alice = CommsMlsEngine::new(pen, alice_sk);
        let bob = CommsMlsEngine::new(pen, bob_sk.clone());
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &auth)
            .expect("create room");
        assert_eq!(alice_group.epoch(), 0);
        assert_eq!(alice_group.member_count(), 1);
        assert_eq!(alice_group.last_generation(), 0);

        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bundle = alice
            .add_member(&mut alice_group, &bob_kp, &auth)
            .expect("add bob");
        assert_eq!(bundle.new_epoch, 1);
        assert_eq!(alice_group.member_count(), 2);

        let mut bob_group = bob
            .join_from_welcome(
                &bundle.welcome_tls,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                &auth,
            )
            .expect("bob join");
        assert_eq!(bob_group.epoch(), 1);
        assert_eq!(bob_group.member_count(), 2);
        assert_eq!(bob_group.members().expect("members").len(), 2);
        assert_eq!(bob_group.last_generation(), 0);

        // Low 7: post-bind KeyPackage generation fails and unused KPs were pruned on join.
        assert!(matches!(
            bob.generate_key_package(),
            Err(CommsError::Storage(_))
        ));
        assert_eq!(bob.prune_unused_key_packages(&bob_group).expect("prune"), 0);

        // Encrypt Alice -> Bob
        let msg = CommsMessage::new_text(1_700_000_000, "hello bob".to_owned()).expect("msg");
        let ct = alice
            .encrypt_message(&mut alice_group, &msg, &auth)
            .expect("encrypt");
        let event = bob
            .process_incoming(&mut bob_group, &ct, &auth)
            .expect("decrypt");
        assert_eq!(
            event,
            ProcessedCommsEvent::Message {
                sender: alice.credential(),
                message: msg,
            }
        );

        // Persist and restore Bob's state (strictly newer generation on import,
        // exact generation on reload), then verify Bob can still send.
        let (blob1, gen1) = bob
            .export_encrypted_storage(&mut bob_group)
            .expect("export storage 1");
        assert_eq!(gen1, 1);
        assert_eq!(bob_group.last_generation(), 1);

        let (blob2, gen2) = bob
            .export_encrypted_storage(&mut bob_group)
            .expect("export storage 2");
        assert_eq!(gen2, 2);
        assert_eq!(bob_group.last_generation(), 2);

        // Strict > check rejects importing gen1 when min_generation == 1 and gen2 when min_generation == 2.
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &bob_sk,
                pen,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                1,
                &auth,
                &blob1,
            ),
            Err(CommsError::Storage(ref m)) if m.contains("rollback")
        ));
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &bob_sk,
                pen,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                2,
                &auth,
                &blob2,
            ),
            Err(CommsError::Storage(ref m)) if m.contains("rollback")
        ));

        // Importing gen2 with min_generation == 1 succeeds.
        let (_bob_imp, bob_imp_grp, imp_gen) = CommsMlsEngine::import_encrypted_storage(
            &bob_sk,
            pen,
            pen.as_bytes(),
            &salt,
            scope.clone(),
            1,
            &auth,
            &blob2,
        )
        .expect("import gen2 > 1");
        assert_eq!(imp_gen, 2);
        assert_eq!(bob_imp_grp.last_generation(), 2);

        // Explicit crash-restart reload requires expected_generation >= 1 and exact match.
        assert!(matches!(
            CommsMlsEngine::reload_current_encrypted_storage(
                &bob_sk,
                pen,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                0,
                &auth,
                &blob2,
            ),
            Err(CommsError::Storage(ref m)) if m.contains("mismatch")
        ));
        assert!(matches!(
            CommsMlsEngine::reload_current_encrypted_storage(
                &bob_sk,
                pen,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                1,
                &auth,
                &blob2,
            ),
            Err(CommsError::Storage(ref m)) if m.contains("mismatch")
        ));
        let (bob2, mut bob2_group) = CommsMlsEngine::reload_current_encrypted_storage(
            &bob_sk,
            pen,
            pen.as_bytes(),
            &salt,
            scope,
            2,
            &auth,
            &blob2,
        )
        .expect("reload current storage");
        assert_eq!(bob2_group.last_generation(), 2);

        let reply = CommsMessage::new_text(1_700_000_001, "hello alice".to_owned()).expect("reply");
        let reply_ct = bob2
            .encrypt_message(&mut bob2_group, &reply, &auth)
            .expect("bob2 encrypt");
        let reply_ev = alice
            .process_incoming(&mut alice_group, &reply_ct, &auth)
            .expect("alice decrypt");
        assert_eq!(
            reply_ev,
            ProcessedCommsEvent::Message {
                sender: bob.credential(),
                message: reply,
            }
        );
    }

    #[test]
    fn revocation_and_unauthorized_member_removal() {
        let pen = GroupId::from_bytes([0x33; 32]);
        let salt = [0x44; 32];
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let carol = make_engine(pen);
        let full_auth = AllowSetAuthority::new([
            (pen, alice.device_pubkey()),
            (pen, bob.device_pubkey()),
            (pen, carol.device_pubkey()),
        ]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &full_auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &full_auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(
                &bob_bundle.welcome_tls,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                &full_auth,
            )
            .expect("bob join");

        let carol_kp = carol.generate_key_package().expect("carol kp");
        let carol_bundle = alice
            .add_member(&mut alice_group, &carol_kp, &full_auth)
            .expect("add carol");
        let bob_ev = bob
            .process_incoming(&mut bob_group, &carol_bundle.commit_tls, &full_auth)
            .expect("bob advance");
        assert_eq!(
            bob_ev,
            ProcessedCommsEvent::EpochAdvanced {
                new_epoch: 2,
                added: vec![carol.credential()],
                removed: vec![],
            }
        );
        let mut carol_group = carol
            .join_from_welcome(
                &carol_bundle.welcome_tls,
                pen.as_bytes(),
                &salt,
                scope,
                &full_auth,
            )
            .expect("carol join");

        // No unauthorized members yet.
        assert!(
            alice
                .remove_unauthorized_members(&mut alice_group, &full_auth)
                .expect("noop remove")
                .is_none()
        );

        // Revoke Carol.
        let reduced_auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        // Message from revoked Carol is rejected fail-closed.
        let carol_msg = CommsMessage::new_text(1_700_000_010, "spoof".to_owned()).expect("msg");
        let carol_ct = carol
            .encrypt_message(&mut carol_group, &carol_msg, &full_auth)
            .expect("carol encrypt");
        assert!(matches!(
            alice.process_incoming(&mut alice_group, &carol_ct, &reduced_auth),
            Err(CommsError::Unauthorized(_))
        ));

        // Alice removes Carol.
        let remove_commit = alice
            .remove_unauthorized_members(&mut alice_group, &reduced_auth)
            .expect("remove carol")
            .expect("commit bytes");
        assert_eq!(alice_group.member_count(), 2);

        let bob_rm_ev = bob
            .process_incoming(&mut bob_group, &remove_commit, &reduced_auth)
            .expect("bob processes remove");
        assert_eq!(
            bob_rm_ev,
            ProcessedCommsEvent::EpochAdvanced {
                new_epoch: 3,
                added: vec![],
                removed: vec![carol.credential()],
            }
        );
        assert_eq!(bob_group.member_count(), 2);
    }

    #[test]
    fn rejects_trailing_bytes_wrong_room_and_tampered_storage() {
        let pen = GroupId::from_bytes([0x55; 32]);
        let salt = [0x66; 32];
        let wrong_salt = [0x77; 32];
        let scope = RoomScope::PenWide;

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let alice = CommsMlsEngine::new(pen, alice_sk.clone());
        let bob = make_engine(pen);
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &auth)
            .expect("create room");
        let mut bob_kp = bob.generate_key_package().expect("bob kp");
        bob_kp.push(0x00);
        assert!(alice.validate_key_package(&bob_kp, &scope, &auth).is_err());

        let bob_kp_valid = bob.generate_key_package().expect("bob kp");
        let bundle = alice
            .add_member(&mut alice_group, &bob_kp_valid, &auth)
            .expect("add bob");
        assert!(
            bob.join_from_welcome(
                &bundle.welcome_tls,
                pen.as_bytes(),
                &wrong_salt,
                scope.clone(),
                &auth
            )
            .is_err()
        );

        let (mut blob, _gen) = alice
            .export_encrypted_storage(&mut alice_group)
            .expect("export storage");
        // Wrong salt (derives wrong room_id) fails AEAD.
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &alice_sk,
                pen,
                pen.as_bytes(),
                &wrong_salt,
                scope.clone(),
                0,
                &auth,
                &blob,
            ),
            Err(CommsError::Storage(_))
        ));
        // Tampered ciphertext fails AEAD.
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &alice_sk,
                pen,
                pen.as_bytes(),
                &salt,
                scope,
                0,
                &auth,
                &blob,
            ),
            Err(CommsError::Storage(_))
        ));
    }

    #[test]
    fn debug_redacts_secret_material() {
        let pen = GroupId::from_bytes([0x88; 32]);
        let salt = [0x99; 32];
        let sk = Ed25519SecretKey::generate().expect("key");
        let sk_hex = hex::encode(sk.as_bytes());
        let engine = CommsMlsEngine::new(pen, sk);
        let auth = AllowSetAuthority::new([(pen, engine.device_pubkey())]);
        let group = engine
            .create_room(pen.as_bytes(), &salt, RoomScope::PenWide, &auth)
            .expect("create room");

        let engine_dbg = format!("{engine:?}");
        let group_dbg = format!("{group:?}");
        assert!(!engine_dbg.contains(&sk_hex));
        assert!(group_dbg.contains("epoch"));
        assert!(group_dbg.contains("member_count"));
    }

    #[test]
    fn b2_queued_add_proposal_not_committed_by_add_or_remove() {
        let pen = GroupId::from_bytes([0xA1; 32]);
        let salt = [0xA2; 32];
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let carol = make_engine(pen);
        let dave = make_engine(pen);
        let full_auth = AllowSetAuthority::new([
            (pen, alice.device_pubkey()),
            (pen, bob.device_pubkey()),
            (pen, carol.device_pubkey()),
            (pen, dave.device_pubkey()),
        ]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &full_auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &full_auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(
                &bob_bundle.welcome_tls,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                &full_auth,
            )
            .expect("bob join");

        // Bob queues a Proposal::Add for Carol while Carol is still authorized.
        let carol_kp_bytes = carol.generate_key_package().expect("carol kp");
        let (carol_kp, _) = alice
            .validate_key_package(&carol_kp_bytes, &scope, &full_auth)
            .expect("validate carol kp");
        let (prop_msg, _prop_ref) = bob_group
            .mls
            .propose_add_member(&bob.provider, &bob.signer, &carol_kp)
            .expect("propose carol");
        let prop_bytes = prop_msg.tls_serialize_detached().expect("serialize prop");
        let ev = alice
            .process_incoming(&mut alice_group, &prop_bytes, &full_auth)
            .expect("alice queues proposal");
        assert_eq!(
            ev,
            ProcessedCommsEvent::ProposalQueued {
                sender: bob.credential()
            }
        );

        // Revoke Carol before Alice commits.
        let no_carol_auth = AllowSetAuthority::new([
            (pen, alice.device_pubkey()),
            (pen, bob.device_pubkey()),
            (pen, dave.device_pubkey()),
        ]);

        // Alice calls add_member(Dave): must NOT consume the stale queued Add for Carol.
        let dave_kp_bytes = dave.generate_key_package().expect("dave kp");
        let dave_bundle = alice
            .add_member(&mut alice_group, &dave_kp_bytes, &no_carol_auth)
            .expect("add dave");
        let members_after_add: Vec<_> = alice_group
            .members()
            .expect("members")
            .into_iter()
            .map(|(_, c)| c.device_pubkey)
            .collect();
        assert!(members_after_add.contains(&dave.device_pubkey()));
        assert!(
            !members_after_add.contains(&carol.device_pubkey()),
            "revoked queued Add proposal must not be committed by add_member"
        );
        bob.process_incoming(&mut bob_group, &dave_bundle.commit_tls, &no_carol_auth)
            .expect("bob advances with dave");

        // Now queue another Add for Carol, revoke both Carol and Dave, and call
        // remove_unauthorized_members: must NOT admit Carol!
        let carol_kp2_bytes = carol.generate_key_package().expect("carol kp 2");
        let (carol_kp2, _) = alice
            .validate_key_package(&carol_kp2_bytes, &scope, &full_auth)
            .expect("validate carol kp 2");
        let (prop_msg2, _) = bob_group
            .mls
            .propose_add_member(&bob.provider, &bob.signer, &carol_kp2)
            .expect("propose carol 2");
        let prop_bytes2 = prop_msg2
            .tls_serialize_detached()
            .expect("serialize prop 2");
        alice
            .process_incoming(&mut alice_group, &prop_bytes2, &full_auth)
            .expect("alice queues proposal 2");

        let only_alice_bob_auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);
        let rm_commit = alice
            .remove_unauthorized_members(&mut alice_group, &only_alice_bob_auth)
            .expect("remove unauthorized")
            .expect("commit bytes");
        let members_after_rm: Vec<_> = alice_group
            .members()
            .expect("members")
            .into_iter()
            .map(|(_, c)| c.device_pubkey)
            .collect();
        assert_eq!(members_after_rm.len(), 2);
        assert!(
            !members_after_rm.contains(&carol.device_pubkey()),
            "revoked queued Add proposal must not be committed by remove_unauthorized_members"
        );
        assert!(!members_after_rm.contains(&dave.device_pubkey()));
        bob.process_incoming(&mut bob_group, &rm_commit, &only_alice_bob_auth)
            .expect("bob processes remove");
    }

    #[test]
    fn s4_update_and_update_path_credential_substitution_rejected() {
        use openmls::prelude::{LeafNodeParameters, NewSignerBundle};

        let pen = GroupId::from_bytes([0xB1; 32]);
        let salt = [0xB2; 32];
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let carol = make_engine(pen);
        let auth = AllowSetAuthority::new([
            (pen, alice.device_pubkey()),
            (pen, bob.device_pubkey()),
            (pen, carol.device_pubkey()),
        ]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &auth)
            .expect("create room");
        let bob_kp_bytes = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp_bytes, &auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(
                &bob_bundle.welcome_tls,
                pen.as_bytes(),
                &salt,
                scope.clone(),
                &auth,
            )
            .expect("bob join");

        // Direct guard check: Bob's leaf node cannot replace Alice's credential.
        let (bob_kp, _) = alice
            .validate_key_package(&bob_kp_bytes, &scope, &auth)
            .expect("validate bob kp");
        assert!(matches!(
            validate_update_leaf_node(bob_kp.leaf_node(), &alice.credential(), &scope, &auth),
            Err(CommsError::Unauthorized(_))
        ));

        // Standalone Proposal::Update swapping Alice's identity to Carol is rejected.
        let new_signer_bundle = NewSignerBundle {
            signer: &carol.signer,
            credential_with_key: carol.signer.credential_with_key(),
        };
        let (update_prop_msg, _) = alice_group
            .mls
            .propose_self_update_with_new_signer(
                &alice.provider,
                &alice.signer,
                new_signer_bundle,
                LeafNodeParameters::default(),
            )
            .expect("build identity-swapping update proposal");
        let update_prop_bytes = update_prop_msg
            .tls_serialize_detached()
            .expect("serialize update proposal");
        assert!(
            matches!(
                bob.process_incoming(&mut bob_group, &update_prop_bytes, &auth),
                Err(CommsError::Unauthorized(_))
            ),
            "Proposal::Update substituting credential must be rejected with Unauthorized"
        );

        // Commit UpdatePath swapping Alice's identity to Carol is rejected.
        alice_group
            .mls
            .clear_pending_proposals(alice.provider.storage())
            .expect("clear pending proposals");
        let new_signer_bundle = NewSignerBundle {
            signer: &carol.signer,
            credential_with_key: carol.signer.credential_with_key(),
        };
        let commit_bundle = alice_group
            .mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .load_psks(alice.provider.storage())
            .expect("load psks")
            .build_with_new_signer(
                alice.provider.rand(),
                alice.provider.crypto(),
                &alice.signer,
                new_signer_bundle,
                |_| true,
            )
            .expect("build identity-swapping commit")
            .stage_commit(&alice.provider)
            .expect("stage commit");
        let commit_bytes = commit_bundle
            .into_commit()
            .tls_serialize_detached()
            .expect("serialize commit");
        assert!(
            matches!(
                bob.process_incoming(&mut bob_group, &commit_bytes, &auth),
                Err(CommsError::Unauthorized(_))
            ),
            "UpdatePath substituting credential must be rejected with Unauthorized"
        );

        // Legitimate same-identity self-update Commit still succeeds.
        alice_group
            .mls
            .clear_pending_commit(alice.provider.storage())
            .expect("clear pending commit");
        let valid_bundle = alice_group
            .mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .load_psks(alice.provider.storage())
            .expect("load psks")
            .build(
                alice.provider.rand(),
                alice.provider.crypto(),
                &alice.signer,
                |_| true,
            )
            .expect("build valid self-update")
            .stage_commit(&alice.provider)
            .expect("stage valid self-update");
        let valid_bytes = valid_bundle
            .into_commit()
            .tls_serialize_detached()
            .expect("serialize valid self-update");
        let ev = bob
            .process_incoming(&mut bob_group, &valid_bytes, &auth)
            .expect("valid self-update accepted");
        assert!(matches!(ev, ProcessedCommsEvent::EpochAdvanced { .. }));
    }

    #[test]
    fn s5_revoked_local_device_cannot_process_incoming() {
        let pen = GroupId::from_bytes([0xC1; 32]);
        let salt = [0xC2; 32];
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let full_auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &full_auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &full_auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(
                &bob_bundle.welcome_tls,
                pen.as_bytes(),
                &salt,
                scope,
                &full_auth,
            )
            .expect("bob join");

        let msg = CommsMessage::new_text(1_700_000_050, "secret".to_owned()).expect("msg");
        let ct = alice
            .encrypt_message(&mut alice_group, &msg, &full_auth)
            .expect("encrypt");

        // Revoke Bob locally: process_incoming must fail closed without decrypting.
        let bob_revoked_auth = AllowSetAuthority::new([(pen, alice.device_pubkey())]);
        let epoch_before = bob_group.epoch();
        assert!(
            matches!(
                bob.process_incoming(&mut bob_group, &ct, &bob_revoked_auth),
                Err(CommsError::Unauthorized(_))
            ),
            "revoked local device must not decrypt incoming messages"
        );
        assert_eq!(bob_group.epoch(), epoch_before);
    }

    #[test]
    fn s6_storage_export_binds_scope_and_increments_generation() {
        use hogman_dag::SubPenId;

        let pen = GroupId::from_bytes([0xD1; 32]);
        let salt = [0xD2; 32];
        let sp1 = RoomScope::SubPen(SubPenId::from_bytes([0x01; 16]));
        let sp2 = RoomScope::SubPen(SubPenId::from_bytes([0x02; 16]));
        let dm = RoomScope::direct_message("alice", "bob").expect("dm scope");

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let alice = CommsMlsEngine::new(pen, alice_sk.clone());
        let auth = AllowSetAuthority::new([(pen, alice.device_pubkey())]);

        let mut grp = alice
            .create_room(pen.as_bytes(), &salt, sp1.clone(), &auth)
            .expect("create subpen room");
        let (blob, gen1) = alice
            .export_encrypted_storage(&mut grp)
            .expect("export subpen storage");
        assert_eq!(gen1, 1);

        // Importing under PenWide, DirectMessage, or a different SubPen must fail.
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &alice_sk,
                pen,
                pen.as_bytes(),
                &salt,
                RoomScope::PenWide,
                0,
                &auth,
                &blob,
            ),
            Err(CommsError::Storage(_))
        ));
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &alice_sk,
                pen,
                pen.as_bytes(),
                &salt,
                dm,
                0,
                &auth,
                &blob,
            ),
            Err(CommsError::Storage(_))
        ));
        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &alice_sk,
                pen,
                pen.as_bytes(),
                &salt,
                sp2,
                0,
                &auth,
                &blob,
            ),
            Err(CommsError::Storage(_))
        ));

        // Matching scope succeeds with min_generation < gen1.
        let (_reloaded, restored_grp, state_gen) = CommsMlsEngine::import_encrypted_storage(
            &alice_sk,
            pen,
            pen.as_bytes(),
            &salt,
            sp1.clone(),
            0,
            &auth,
            &blob,
        )
        .expect("import with matching scope");
        assert_eq!(*restored_grp.scope(), sp1);
        assert_eq!(state_gen, 1);
    }

    #[test]
    fn s4_multi_group_blob_import_rejected() {
        let pen = GroupId::from_bytes([0xD5; 32]);
        let salt_a = [0xD6; 32];
        let salt_b = [0xD7; 32];
        let scope = RoomScope::PenWide;
        let room_a = derive_mls_room_id(pen.as_bytes(), &salt_a, &scope).expect("room a");
        let room_b = derive_mls_room_id(pen.as_bytes(), &salt_b, &scope).expect("room b");

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let alice_a = CommsMlsEngine::new(pen, alice_sk.clone());
        let alice_b = CommsMlsEngine::new(pen, alice_sk.clone());
        let auth = AllowSetAuthority::new([(pen, alice_a.device_pubkey())]);

        let _grp_a = alice_a
            .create_room(pen.as_bytes(), &salt_a, scope.clone(), &auth)
            .expect("create room a");
        let _grp_b = alice_b
            .create_room(pen.as_bytes(), &salt_b, scope.clone(), &auth)
            .expect("create room b");

        let gid_a = openmls::group::GroupId::from_slice(room_a.as_bytes());
        let gid_b = openmls::group::GroupId::from_slice(room_b.as_bytes());
        let mut combined = alice_a
            .provider
            .storage()
            .export_single_group(&gid_a, &BTreeSet::new(), None)
            .expect("export a");
        let entries_b = alice_b
            .provider
            .storage()
            .export_single_group(&gid_b, &BTreeSet::new(), None)
            .expect("export b");
        combined.extend(entries_b);

        let plaintext = encode_storage_entries(combined).expect("encode combined");
        let generation = 1u64;
        let key = derive_state_key(&alice_sk, &pen, &room_a, &scope).expect("state key");
        let aad = state_aad(&pen, &room_a, &scope, generation).expect("state aad");
        let nonce = [0x42u8; STATE_NONCE_LEN];
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).expect("cipher");
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .expect("encrypt");
        let mut blob = Vec::with_capacity(STATE_HEADER_LEN + ciphertext.len());
        blob.extend_from_slice(&COMMS_PROTOCOL_VERSION.to_be_bytes());
        blob.extend_from_slice(&generation.to_be_bytes());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        assert!(matches!(
            CommsMlsEngine::import_encrypted_storage(
                &alice_sk,
                pen,
                pen.as_bytes(),
                &salt_a,
                scope,
                0,
                &auth,
                &blob,
            ),
            Err(CommsError::Storage(_))
        ));
    }

    #[test]
    fn s9_ingress_rejects_public_message_wire_format() {
        use openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;

        let pen = GroupId::from_bytes([0xE1; 32]);
        let salt = [0xE2; 32];
        let scope = RoomScope::PenWide;
        let room_id = derive_mls_room_id(pen.as_bytes(), &salt, &scope).expect("room id");

        let alice = make_engine(pen);
        let auth = AllowSetAuthority::new([(pen, alice.device_pubkey())]);
        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope, &auth)
            .expect("create room");

        // Build a valid TLS-encoded PublicMessage for the same room_id on a separate engine.
        let sender = make_engine(pen);
        let plaintext_cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(COMMS_CIPHERSUITE)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mls_gid = openmls::group::GroupId::from_slice(room_id.as_bytes());
        let mut pt_group = MlsGroup::new_with_group_id(
            &sender.provider,
            &sender.signer,
            &plaintext_cfg,
            mls_gid,
            sender.signer.credential_with_key(),
        )
        .expect("create plaintext group");
        let (pt_msg, _) = pt_group
            .propose_self_update(
                &sender.provider,
                &sender.signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .expect("create plaintext public message");
        let pt_bytes = pt_msg.tls_serialize_detached().expect("serialize public");

        let err = alice
            .process_incoming(&mut alice_group, &pt_bytes, &auth)
            .expect_err("PublicMessage must be rejected");
        assert!(
            matches!(err, CommsError::Mls(ref m) if m.contains("PrivateMessage")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn s9_welcome_with_seeded_psk_hits_explicit_psk_guard() {
        use openmls::schedule::psk::PreSharedKeyId;

        let pen = GroupId::from_bytes([0xE5; 32]);
        let salt = [0xE6; 32];
        let scope = RoomScope::PenWide;
        let room_id = derive_mls_room_id(pen.as_bytes(), &salt, &scope).expect("room id");

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let psk_cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(COMMS_CIPHERSUITE)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let mut psk_group = MlsGroup::new_with_group_id(
            &alice.provider,
            &alice.signer,
            &psk_cfg,
            openmls::group::GroupId::from_slice(room_id.as_bytes()),
            alice.signer.credential_with_key(),
        )
        .expect("create psk group");
        let psk_id = PreSharedKeyId::external(b"hogman-forbidden-psk".to_vec(), vec![0x11; 32]);
        psk_id
            .store(&alice.provider, &[0xAA; 32])
            .expect("store alice psk");
        psk_id
            .store(&bob.provider, &[0xAA; 32])
            .expect("seed bob psk");
        psk_group
            .propose_pre_shared_key(&alice.provider, &alice.signer, psk_id)
            .expect("propose psk");

        let bob_kp_tls = bob.generate_key_package().expect("bob kp");
        let (bob_kp, _) = bob
            .validate_key_package(&bob_kp_tls, &scope, &auth)
            .expect("validate bob kp");
        let bundle = psk_group
            .commit_builder()
            .consume_proposal_store(true)
            .propose_adds([bob_kp])
            .load_psks(alice.provider.storage())
            .expect("load psks")
            .build(
                alice.provider.rand(),
                alice.provider.crypto(),
                &alice.signer,
                |_| true,
            )
            .expect("build psk commit")
            .stage_commit(&alice.provider)
            .expect("stage psk commit");
        let (_, welcome_opt, _) = bundle.into_messages();
        let welcome = welcome_opt.expect("add+psk commit emits Welcome");
        let welcome_tls = welcome.tls_serialize_detached().expect("serialize welcome");

        let err = bob
            .join_from_welcome(&welcome_tls, pen.as_bytes(), &salt, scope, &auth)
            .expect_err("seeded PSK Welcome must be rejected");
        assert!(
            matches!(err, CommsError::Mls(ref msg) if msg == "MLS Welcome with pre-shared keys is forbidden"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn low6_pending_proposal_cap_enforced() {
        let pen = GroupId::from_bytes([0xF1; 32]);
        let salt = [0xF2; 32];
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(&bob_bundle.welcome_tls, pen.as_bytes(), &salt, scope, &auth)
            .expect("bob join");

        for i in 0..MAX_PENDING_PROPOSALS_PER_EPOCH {
            let (prop_msg, _) = bob_group
                .mls
                .propose_self_update(
                    &bob.provider,
                    &bob.signer,
                    openmls::prelude::LeafNodeParameters::default(),
                )
                .expect("propose update");
            let prop_bytes = prop_msg.tls_serialize_detached().expect("serialize prop");
            let ev = alice
                .process_incoming(&mut alice_group, &prop_bytes, &auth)
                .unwrap_or_else(|e| panic!("proposal {i} failed: {e:?}"));
            assert!(matches!(ev, ProcessedCommsEvent::ProposalQueued { .. }));
        }

        let (extra_msg, _) = bob_group
            .mls
            .propose_self_update(
                &bob.provider,
                &bob.signer,
                openmls::prelude::LeafNodeParameters::default(),
            )
            .expect("extra proposal");
        let extra_bytes = extra_msg.tls_serialize_detached().expect("serialize extra");
        assert!(matches!(
            alice.process_incoming(&mut alice_group, &extra_bytes, &auth),
            Err(CommsError::RoomFull)
        ));
    }

    #[test]
    fn low7_join_prunes_unused_key_packages_and_rejects_post_bind_kp() {
        let pen = GroupId::from_bytes([0xF5; 32]);
        let salt = [0xF6; 32];
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(pen.as_bytes(), &salt, scope.clone(), &auth)
            .expect("create room");
        // Generate an extra unused KeyPackage before joining.
        let _unused_kp = bob.generate_key_package().expect("unused kp");
        let used_kp = bob.generate_key_package().expect("used kp");
        let bundle = alice
            .add_member(&mut alice_group, &used_kp, &auth)
            .expect("add bob");
        let bob_group = bob
            .join_from_welcome(&bundle.welcome_tls, pen.as_bytes(), &salt, scope, &auth)
            .expect("bob join");

        // All unused KeyPackages and their EncryptionKeyPairs were pruned on join.
        assert_eq!(bob.prune_unused_key_packages(&bob_group).expect("prune"), 0);
        // Generating another KeyPackage after binding fails closed.
        assert!(matches!(
            bob.generate_key_package(),
            Err(CommsError::Storage(_))
        ));
    }
}
