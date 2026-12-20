//! RFC 9420 MLS session management, authorization enforcement, and encrypted
//! local state persistence for Hogman `COMMS`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::Cursor;
use std::sync::RwLock;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hogman_dag::crypto::{Ed25519PublicKey, Ed25519SecretKey, GroupId};
use openmls::prelude::{
    AddProposal, Extensions, GroupContext, KeyPackage, KeyPackageIn, LeafNode, LeafNodeIndex,
    MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    OpenMlsProvider, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProcessedWelcome,
    Proposal, ProtocolMessage, ProtocolVersion, Sender, StagedCommit, tls_codec::Deserialize as _,
    tls_codec::Serialize as _,
};
use openmls_memory_storage::MemoryStorage;
use serde_bytes::ByteBuf;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto_provider::AwsLcOpenMlsProvider;
use crate::envelope::{CommsMessage, MlsRoomId};
use crate::identity::{CommsAuthority, CommsCredential, Layer0DeviceSigner, RoomScope};
use crate::{
    COMMS_CIPHERSUITE, COMMS_PROTOCOL_VERSION, COMMS_STATE_AAD_DOMAIN, COMMS_STATE_KEY_CONTEXT,
    CommsError, MAX_COMMS_ROOM_DEVICES, MAX_LOCAL_STATE_BYTES, Result,
};

/// Maximum number of past epoch secrets retained for out-of-order message decryption.
const MAX_PAST_EPOCHS: usize = 4;

/// Length of the 2-byte big-endian state format version prefix.
const STATE_VERSION_LEN: usize = 2;

/// Length of the XChaCha20-Poly1305 nonce in bytes.
const STATE_NONCE_LEN: usize = 24;

/// Length of the Poly1305 authentication tag in bytes.
const STATE_TAG_LEN: usize = 16;

/// Combined byte length of `[version(2) || nonce(24)]` header.
const STATE_HEADER_LEN: usize = STATE_VERSION_LEN + STATE_NONCE_LEN;

/// An active or inactive RFC 9420 MLS room bound to a Hogman [`MlsRoomId`] and [`RoomScope`].
pub struct CommsGroup {
    room_id: MlsRoomId,
    scope: RoomScope,
    mls: MlsGroup,
}

impl fmt::Debug for CommsGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommsGroup")
            .field("room_id", &self.room_id)
            .field("scope", &self.scope)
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
    /// Creates a new MLS engine with an empty in-memory OpenMLS store.
    pub fn new(group_id: GroupId, sk_transport: Ed25519SecretKey) -> Self {
        let provider = AwsLcOpenMlsProvider::with_storage(MemoryStorage::default());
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
    pub fn generate_key_package(&self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .build(
                COMMS_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.signer.credential_with_key(),
            )
            .map_err(|e| CommsError::Mls(format!("generate MLS KeyPackage failed: {e}")))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| CommsError::Mls(format!("serialize MLS KeyPackage failed: {e}")))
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
            .map_err(|e| CommsError::Mls(format!("invalid MLS KeyPackage TLS encoding: {e}")))?;
        let kp = kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| CommsError::Mls(format!("MLS KeyPackage validation failed: {e}")))?;
        if kp.ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Mls(format!(
                "unsupported MLS KeyPackage ciphersuite: {:?}",
                kp.ciphersuite()
            )));
        }
        let cred = validate_leaf_node_authorized(kp.leaf_node(), scope, authority)?;
        Ok((kp, cred))
    }

    /// Creates a new MLS room with this engine as the sole initial member.
    pub fn create_room(
        &self,
        room_id: MlsRoomId,
        scope: RoomScope,
        authority: &dyn CommsAuthority,
    ) -> Result<CommsGroup> {
        self.verify_self_authorized(&scope, authority)?;
        let config = create_config();
        let mls_group_id = openmls::group::GroupId::from_slice(room_id.as_bytes());
        let mls = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            mls_group_id,
            self.signer.credential_with_key(),
        )
        .map_err(|e| CommsError::Mls(format!("create MLS room failed: {e}")))?;
        Ok(CommsGroup {
            room_id,
            scope,
            mls,
        })
    }

    /// Validates, adds, and commits a new authorized device into `group`.
    pub fn add_member(
        &self,
        group: &mut CommsGroup,
        key_package_tls: &[u8],
        authority: &dyn CommsAuthority,
    ) -> Result<AddMemberBundle> {
        self.verify_self_authorized(&group.scope, authority)?;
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
            .map_err(|e| CommsError::Mls(format!("load PSKs for add commit failed: {e}")))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(|e| CommsError::Mls(format!("build add MLS member commit failed: {e}")))?
            .stage_commit(&self.provider)
            .map_err(|e| CommsError::Mls(format!("stage add MLS member commit failed: {e}")))?;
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
            .map_err(|e| CommsError::Mls(format!("merge pending add commit failed: {e}")))?;
        let commit_tls = commit_msg
            .tls_serialize_detached()
            .map_err(|e| CommsError::Mls(format!("serialize MLS commit failed: {e}")))?;
        let welcome_tls = welcome_msg
            .tls_serialize_detached()
            .map_err(|e| CommsError::Mls(format!("serialize MLS welcome failed: {e}")))?;
        Ok(AddMemberBundle {
            commit_tls,
            welcome_tls,
            new_epoch: group.epoch(),
        })
    }

    /// Joins an existing MLS room from a TLS-encoded `Welcome` message after
    /// verifying room ID, ciphersuite, capacity, and every member leaf against `authority`.
    pub fn join_from_welcome(
        &self,
        welcome_tls: &[u8],
        expected_room_id: MlsRoomId,
        scope: RoomScope,
        authority: &dyn CommsAuthority,
    ) -> Result<CommsGroup> {
        self.verify_self_authorized(&scope, authority)?;
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_tls)
            .map_err(|e| CommsError::Mls(format!("invalid MLS Welcome TLS encoding: {e}")))?;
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
            return Err(CommsError::Mls(format!(
                "unsupported MLS Welcome ciphersuite: {:?}",
                welcome.ciphersuite()
            )));
        }

        let processed = ProcessedWelcome::new_from_welcome(&self.provider, &join_config(), welcome)
            .map_err(|e| CommsError::Mls(format!("process MLS Welcome failed: {e}")))?;
        if !processed.psks().is_empty() {
            return Err(CommsError::Mls(
                "MLS Welcome with pre-shared keys is forbidden".to_owned(),
            ));
        }
        let staged = processed
            .into_staged_welcome(&self.provider, None)
            .map_err(|e| CommsError::Mls(format!("stage MLS Welcome failed: {e}")))?;

        if staged.group_context().group_id().as_slice() != expected_room_id.as_bytes() {
            return Err(CommsError::Mls(
                "MLS Welcome group_id does not match expected room_id".to_owned(),
            ));
        }
        if staged.group_context().ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Mls(format!(
                "unsupported MLS Welcome group ciphersuite: {:?}",
                staged.group_context().ciphersuite()
            )));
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
            .map_err(|e| CommsError::Mls(format!("finalize MLS group from Welcome failed: {e}")))?;

        Ok(CommsGroup {
            room_id: expected_room_id,
            scope,
            mls,
        })
    }

    /// Encrypts a canonical [`CommsMessage`] as an MLS `PrivateMessage`.
    pub fn encrypt_message(
        &self,
        group: &mut CommsGroup,
        msg: &CommsMessage,
        authority: &dyn CommsAuthority,
    ) -> Result<Vec<u8>> {
        self.verify_self_authorized(&group.scope, authority)?;
        let plaintext = Zeroizing::new(msg.encode_canonical()?);
        let mls_out = group
            .mls
            .create_message(&self.provider, &self.signer, plaintext.as_slice())
            .map_err(|e| CommsError::Mls(format!("create MLS application message failed: {e}")))?;
        mls_out
            .tls_serialize_detached()
            .map_err(|e| CommsError::Mls(format!("serialize MLS application message failed: {e}")))
    }

    /// Processes an incoming MLS `PrivateMessage` frame, strictly enforcing
    /// ciphertext framing, room ID binding, and Layer-0 authority checks before
    /// decoding payloads or mutating group state.
    pub fn process_incoming(
        &self,
        group: &mut CommsGroup,
        mls_bytes: &[u8],
        authority: &dyn CommsAuthority,
    ) -> Result<ProcessedCommsEvent> {
        self.verify_self_authorized(&group.scope, authority)?;

        let msg_in = MlsMessageIn::tls_deserialize_exact(mls_bytes)
            .map_err(|e| CommsError::Mls(format!("invalid MLS message TLS encoding: {e}")))?;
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
            .map_err(|e| CommsError::Mls(format!("process MLS message failed: {e}")))?;

        let sender_leaf_index = match processed.sender() {
            Sender::Member(idx) => *idx,
            _ => {
                return Err(CommsError::Unauthorized(
                    "non-member MLS sender rejected".to_owned(),
                ));
            }
        };

        let sender_member = group.mls.member_at(sender_leaf_index).ok_or_else(|| {
            CommsError::Unauthorized(format!(
                "MLS sender leaf index {sender_leaf_index} not found in group"
            ))
        })?;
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
                    &sender_cred,
                    &group.scope,
                    authority,
                )?;
                group
                    .mls
                    .store_pending_proposal(self.provider.storage(), *queued)
                    .map_err(|e| {
                        CommsError::Mls(format!("store pending MLS proposal failed: {e}"))
                    })?;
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
            .map_err(|e| CommsError::Mls(format!("load PSKs for remove commit failed: {e}")))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(|e| CommsError::Mls(format!("build remove MLS members commit failed: {e}")))?
            .stage_commit(&self.provider)
            .map_err(|e| CommsError::Mls(format!("stage remove MLS members commit failed: {e}")))?;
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
            .map_err(|e| CommsError::Mls(format!("merge pending remove commit failed: {e}")))?;
        let commit_tls = commit_msg
            .tls_serialize_detached()
            .map_err(|e| CommsError::Mls(format!("serialize MLS remove commit failed: {e}")))?;
        Ok(Some(commit_tls))
    }

    /// Deterministically serializes and encrypts the OpenMLS provider storage
    /// using a BLAKE3-derived key and AAD bound to
    /// `(sk_transport, group_id, room_id, scope)`.
    ///
    /// Wire format: `[version(2 BE) || nonce(24) || xchacha20poly1305_ciphertext_with_tag]`.
    ///
    /// # Isolation & anti-rollback
    ///
    /// Each [`CommsMlsEngine`] must hold at most one room (the entire in-memory
    /// OpenMLS storage map is exported and restored as a single snapshot).
    /// This blob format does not enforce anti-rollback on its own; callers that
    /// require rollback protection must track a monotonic counter externally.
    pub fn export_encrypted_storage(
        &self,
        room_id: MlsRoomId,
        scope: &RoomScope,
    ) -> Result<Vec<u8>> {
        let mls_group_id = openmls::group::GroupId::from_slice(room_id.as_bytes());
        let mls = MlsGroup::load(self.provider.storage(), &mls_group_id)
            .map_err(|e| CommsError::Storage(format!("load MLS group failed: {e}")))?
            .ok_or_else(|| {
                CommsError::Storage("MLS storage does not contain expected room".to_owned())
            })?;
        if mls.group_id().as_slice() != room_id.as_bytes() {
            return Err(CommsError::Storage(
                "loaded MLS group_id does not match expected room_id".to_owned(),
            ));
        }
        if mls.ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Storage(format!(
                "loaded MLS group ciphersuite mismatch: {:?}",
                mls.ciphersuite()
            )));
        }
        validate_group_context_extensions(mls.extensions())?;

        let mut ordered: BTreeMap<ByteBuf, ByteBuf> = {
            let values = self
                .provider
                .storage()
                .values
                .read()
                .map_err(|_| CommsError::Storage("MLS storage lock poisoned".to_owned()))?;
            let mut map = BTreeMap::new();
            for (k, v) in values.iter() {
                map.insert(ByteBuf::from(k.as_slice()), ByteBuf::from(v.as_slice()));
            }
            map
        };

        let mut plaintext = Zeroizing::new(Vec::new());
        let encode_res = ciborium::ser::into_writer(&ordered, &mut *plaintext);
        for value in ordered.values_mut() {
            value.as_mut_slice().zeroize();
        }
        encode_res
            .map_err(|e| CommsError::Storage(format!("CBOR encode MLS storage failed: {e}")))?;

        let max_plaintext = MAX_LOCAL_STATE_BYTES.saturating_sub(STATE_HEADER_LEN + STATE_TAG_LEN);
        if plaintext.len() > max_plaintext {
            return Err(CommsError::Storage(format!(
                "serialized MLS state ({} bytes) exceeds maximum ({MAX_LOCAL_STATE_BYTES} bytes)",
                plaintext.len()
            )));
        }

        let key = derive_state_key(
            self.signer.sk_transport(),
            &self.group_id(),
            &room_id,
            scope,
        );
        let aad = state_aad(&self.group_id(), &room_id, scope);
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
            return Err(CommsError::Storage(format!(
                "encrypted MLS state ({total_len} bytes) exceeds maximum ({MAX_LOCAL_STATE_BYTES} bytes)"
            )));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&COMMS_PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts and restores an MLS engine and [`CommsGroup`] previously saved
    /// by [`Self::export_encrypted_storage`].
    ///
    /// Fails closed if `group_id`, `room_id`, or `scope` does not match the
    /// snapshot, enforcing the same one-room-per-engine isolation invariant.
    /// Callers requiring rollback protection must enforce a monotonic counter
    /// externally.
    pub fn import_encrypted_storage(
        group_id: GroupId,
        sk_transport: Ed25519SecretKey,
        room_id: MlsRoomId,
        scope: RoomScope,
        blob: &[u8],
    ) -> Result<(Self, CommsGroup)> {
        if blob.len() > MAX_LOCAL_STATE_BYTES {
            return Err(CommsError::Storage(format!(
                "encrypted MLS state ({} bytes) exceeds maximum ({MAX_LOCAL_STATE_BYTES} bytes)",
                blob.len()
            )));
        }
        if blob.len() < STATE_HEADER_LEN + STATE_TAG_LEN {
            return Err(CommsError::Storage(
                "encrypted MLS state blob is truncated".to_owned(),
            ));
        }
        let version = u16::from_be_bytes([blob[0], blob[1]]);
        if version != COMMS_PROTOCOL_VERSION {
            return Err(CommsError::Storage(format!(
                "unsupported encrypted MLS state version: {version}"
            )));
        }

        let nonce: [u8; STATE_NONCE_LEN] = blob[STATE_VERSION_LEN..STATE_HEADER_LEN]
            .try_into()
            .map_err(|_| CommsError::Storage("invalid state nonce length".to_owned()))?;
        let ciphertext = &blob[STATE_HEADER_LEN..];

        let key = derive_state_key(&sk_transport, &group_id, &room_id, &scope);
        let aad = state_aad(&group_id, &room_id, &scope);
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

        let mut cursor = Cursor::new(plaintext.as_slice());
        let ordered: BTreeMap<ByteBuf, ByteBuf> = ciborium::de::from_reader(&mut cursor)
            .map_err(|e| CommsError::Storage(format!("CBOR decode MLS storage failed: {e}")))?;
        if cursor.position() as usize != plaintext.len() {
            return Err(CommsError::Storage(
                "trailing bytes after CBOR MLS storage map".to_owned(),
            ));
        }

        let mut entries = HashMap::with_capacity(ordered.len());
        for (k, v) in ordered {
            entries.insert(k.into_vec(), v.into_vec());
        }

        let storage = MemoryStorage {
            values: RwLock::new(entries),
        };
        let provider = AwsLcOpenMlsProvider::with_storage(storage);
        let mls_group_id = openmls::group::GroupId::from_slice(room_id.as_bytes());
        let mls = MlsGroup::load(provider.storage(), &mls_group_id)
            .map_err(|e| CommsError::Storage(format!("load MLS group failed: {e}")))?
            .ok_or_else(|| {
                CommsError::Storage("encrypted MLS state does not contain expected room".to_owned())
            })?;

        if mls.group_id().as_slice() != room_id.as_bytes() {
            return Err(CommsError::Storage(
                "loaded MLS group_id does not match expected room_id".to_owned(),
            ));
        }
        if mls.ciphersuite() != COMMS_CIPHERSUITE {
            return Err(CommsError::Storage(format!(
                "loaded MLS group ciphersuite mismatch: {:?}",
                mls.ciphersuite()
            )));
        }
        validate_group_context_extensions(mls.extensions())?;

        let signer = Layer0DeviceSigner::new(group_id, sk_transport);
        let engine = Self { provider, signer };
        let group = CommsGroup {
            room_id,
            scope,
            mls,
        };
        Ok((engine, group))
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
            return Err(CommsError::Mls(format!(
                "unsupported staged commit ciphersuite: {:?}",
                staged.group_context().ciphersuite()
            )));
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
            let prop_sender = group.mls.member_at(prop_sender_idx).ok_or_else(|| {
                CommsError::Unauthorized(format!(
                    "proposal sender leaf index {prop_sender_idx} not found in group"
                ))
            })?;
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
            .map_err(|e| CommsError::Mls(format!("merge staged MLS commit failed: {e}")))?;

        Ok(ProcessedCommsEvent::EpochAdvanced {
            new_epoch,
            added,
            removed,
        })
    }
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
    let kp = add_prop.key_package();
    if kp.ciphersuite() != COMMS_CIPHERSUITE {
        return Err(CommsError::Mls(format!(
            "unsupported MLS ciphersuite in Add proposal: {:?}",
            kp.ciphersuite()
        )));
    }
    validate_leaf_node_authorized(kp.leaf_node(), scope, authority)
}

fn validate_group_context_extensions(extensions: &Extensions<GroupContext>) -> Result<()> {
    if let Some(ext) = extensions.iter().next() {
        return Err(CommsError::Mls(format!(
            "unexpected MLS GroupContext extension: {:?}",
            ext.extension_type()
        )));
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

fn validate_proposal_allowed(
    proposal: &Proposal,
    sender_cred: &CommsCredential,
    scope: &RoomScope,
    authority: &dyn CommsAuthority,
) -> Result<()> {
    match proposal {
        Proposal::Add(add_prop) => {
            let _ = validate_add_proposal(add_prop, scope, authority)?;
            Ok(())
        }
        Proposal::Update(update_prop) => {
            validate_update_leaf_node(update_prop.leaf_node(), sender_cred, scope, authority)
        }
        Proposal::Remove(_) | Proposal::SelfRemove => Ok(()),
        Proposal::ExternalInit(_)
        | Proposal::PreSharedKey(_)
        | Proposal::ReInit(_)
        | Proposal::GroupContextExtensions(_)
        | Proposal::Custom(_) => Err(CommsError::Mls("disallowed MLS proposal type".to_owned())),
    }
}

fn encode_room_scope(scope: &RoomScope) -> Vec<u8> {
    match scope {
        RoomScope::PenWide => vec![0x01],
        RoomScope::SubPen(sp_id) => {
            let mut out = Vec::with_capacity(1 + sp_id.as_bytes().len());
            out.push(0x02);
            out.extend_from_slice(sp_id.as_bytes());
            out
        }
        RoomScope::DirectMessage => vec![0x03],
    }
}

fn derive_state_key(
    sk_transport: &Ed25519SecretKey,
    group_id: &GroupId,
    room_id: &MlsRoomId,
    scope: &RoomScope,
) -> Zeroizing<[u8; 32]> {
    let scope_bytes = encode_room_scope(scope);
    let mut input = Zeroizing::new(Vec::with_capacity(96 + scope_bytes.len()));
    input.extend_from_slice(sk_transport.as_bytes());
    input.extend_from_slice(group_id.as_bytes());
    input.extend_from_slice(room_id.as_bytes());
    input.extend_from_slice(&scope_bytes);
    Zeroizing::new(blake3::derive_key(COMMS_STATE_KEY_CONTEXT, &input))
}

fn state_aad(group_id: &GroupId, room_id: &MlsRoomId, scope: &RoomScope) -> Vec<u8> {
    let scope_bytes = encode_room_scope(scope);
    let mut aad = Vec::with_capacity(
        COMMS_STATE_AAD_DOMAIN.len() + STATE_VERSION_LEN + 32 + 32 + scope_bytes.len(),
    );
    aad.extend_from_slice(COMMS_STATE_AAD_DOMAIN);
    aad.extend_from_slice(&COMMS_PROTOCOL_VERSION.to_be_bytes());
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(room_id.as_bytes());
    aad.extend_from_slice(&scope_bytes);
    aad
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
        let room_id = MlsRoomId::from_bytes([0x22; 32]);
        let scope = RoomScope::PenWide;

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let bob_sk = Ed25519SecretKey::generate().expect("bob key");
        let alice = CommsMlsEngine::new(pen, alice_sk.clone());
        let bob = CommsMlsEngine::new(pen, bob_sk.clone());
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(room_id, scope, &auth)
            .expect("create room");
        assert_eq!(alice_group.epoch(), 0);
        assert_eq!(alice_group.member_count(), 1);

        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bundle = alice
            .add_member(&mut alice_group, &bob_kp, &auth)
            .expect("add bob");
        assert_eq!(bundle.new_epoch, 1);
        assert_eq!(alice_group.member_count(), 2);

        let mut bob_group = bob
            .join_from_welcome(&bundle.welcome_tls, room_id, scope, &auth)
            .expect("bob join");
        assert_eq!(bob_group.epoch(), 1);
        assert_eq!(bob_group.member_count(), 2);
        assert_eq!(bob_group.members().expect("members").len(), 2);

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
                message: msg.clone(),
            }
        );

        // Persist and restore Bob's state, then verify Bob can still decrypt and send.
        let blob = bob
            .export_encrypted_storage(room_id, &scope)
            .expect("export storage");
        let (bob2, mut bob2_group) =
            CommsMlsEngine::import_encrypted_storage(pen, bob_sk, room_id, scope, &blob)
                .expect("import storage");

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
        let room_id = MlsRoomId::from_bytes([0x44; 32]);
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
            .create_room(room_id, scope, &full_auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &full_auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(&bob_bundle.welcome_tls, room_id, scope, &full_auth)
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
            .join_from_welcome(&carol_bundle.welcome_tls, room_id, scope, &full_auth)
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
        assert!(
            alice
                .process_incoming(&mut alice_group, &carol_ct, &reduced_auth)
                .is_err()
        );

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
        let room_id = MlsRoomId::from_bytes([0x66; 32]);
        let wrong_room = MlsRoomId::from_bytes([0x77; 32]);
        let scope = RoomScope::PenWide;

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let alice = CommsMlsEngine::new(pen, alice_sk.clone());
        let bob = make_engine(pen);
        let auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(room_id, scope, &auth)
            .expect("create room");
        let mut bob_kp = bob.generate_key_package().expect("bob kp");
        bob_kp.push(0x00);
        assert!(alice.validate_key_package(&bob_kp, &scope, &auth).is_err());

        let bob_kp_valid = bob.generate_key_package().expect("bob kp");
        let bundle = alice
            .add_member(&mut alice_group, &bob_kp_valid, &auth)
            .expect("add bob");
        assert!(
            bob.join_from_welcome(&bundle.welcome_tls, wrong_room, scope, &auth)
                .is_err()
        );

        let mut blob = alice
            .export_encrypted_storage(room_id, &scope)
            .expect("export storage");
        // Wrong room_id fails AEAD.
        assert!(
            CommsMlsEngine::import_encrypted_storage(
                pen,
                alice_sk.clone(),
                wrong_room,
                scope,
                &blob,
            )
            .is_err()
        );
        // Tampered ciphertext fails AEAD.
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(
            CommsMlsEngine::import_encrypted_storage(pen, alice_sk, room_id, scope, &blob).is_err()
        );
    }

    #[test]
    fn debug_redacts_secret_material() {
        let pen = GroupId::from_bytes([0x88; 32]);
        let room_id = MlsRoomId::from_bytes([0x99; 32]);
        let sk = Ed25519SecretKey::generate().expect("key");
        let sk_hex = hex::encode(sk.as_bytes());
        let engine = CommsMlsEngine::new(pen, sk);
        let auth = AllowSetAuthority::new([(pen, engine.device_pubkey())]);
        let group = engine
            .create_room(room_id, RoomScope::PenWide, &auth)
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
        let room_id = MlsRoomId::from_bytes([0xA2; 32]);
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
            .create_room(room_id, scope, &full_auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &full_auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(&bob_bundle.welcome_tls, room_id, scope, &full_auth)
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
        let room_id = MlsRoomId::from_bytes([0xB2; 32]);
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
            .create_room(room_id, scope, &auth)
            .expect("create room");
        let bob_kp_bytes = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp_bytes, &auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(&bob_bundle.welcome_tls, room_id, scope, &auth)
            .expect("bob join");

        // Direct guard check: Bob's leaf node cannot replace Alice's credential.
        let (bob_kp, _) = alice
            .validate_key_package(&bob_kp_bytes, &scope, &auth)
            .expect("validate bob kp");
        assert!(
            validate_update_leaf_node(bob_kp.leaf_node(), &alice.credential(), &scope, &auth)
                .is_err()
        );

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
            bob.process_incoming(&mut bob_group, &update_prop_bytes, &auth)
                .is_err(),
            "Proposal::Update substituting credential must be rejected"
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
            bob.process_incoming(&mut bob_group, &commit_bytes, &auth)
                .is_err(),
            "UpdatePath substituting credential must be rejected"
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
        let room_id = MlsRoomId::from_bytes([0xC2; 32]);
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let bob = make_engine(pen);
        let full_auth =
            AllowSetAuthority::new([(pen, alice.device_pubkey()), (pen, bob.device_pubkey())]);

        let mut alice_group = alice
            .create_room(room_id, scope, &full_auth)
            .expect("create room");
        let bob_kp = bob.generate_key_package().expect("bob kp");
        let bob_bundle = alice
            .add_member(&mut alice_group, &bob_kp, &full_auth)
            .expect("add bob");
        let mut bob_group = bob
            .join_from_welcome(&bob_bundle.welcome_tls, room_id, scope, &full_auth)
            .expect("bob join");

        let msg = CommsMessage::new_text(1_700_000_050, "secret".to_owned()).expect("msg");
        let ct = alice
            .encrypt_message(&mut alice_group, &msg, &full_auth)
            .expect("encrypt");

        // Revoke Bob locally: process_incoming must fail closed without decrypting.
        let bob_revoked_auth = AllowSetAuthority::new([(pen, alice.device_pubkey())]);
        let epoch_before = bob_group.epoch();
        assert!(
            bob.process_incoming(&mut bob_group, &ct, &bob_revoked_auth)
                .is_err(),
            "revoked local device must not decrypt incoming messages"
        );
        assert_eq!(bob_group.epoch(), epoch_before);
    }

    #[test]
    fn s6_storage_export_requires_room_and_binds_scope() {
        use hogman_dag::SubPenId;

        let pen = GroupId::from_bytes([0xD1; 32]);
        let room_id = MlsRoomId::from_bytes([0xD2; 32]);
        let sp1 = RoomScope::SubPen(SubPenId::from_bytes([0x01; 16]));
        let sp2 = RoomScope::SubPen(SubPenId::from_bytes([0x02; 16]));

        let alice_sk = Ed25519SecretKey::generate().expect("alice key");
        let alice = CommsMlsEngine::new(pen, alice_sk.clone());
        let auth = AllowSetAuthority::new([(pen, alice.device_pubkey())]);

        // Empty engine without the requested room fails closed on export.
        assert!(alice.export_encrypted_storage(room_id, &sp1).is_err());

        let _grp = alice
            .create_room(room_id, sp1, &auth)
            .expect("create subpen room");
        let blob = alice
            .export_encrypted_storage(room_id, &sp1)
            .expect("export subpen storage");

        // Importing under PenWide, DirectMessage, or a different SubPen must fail AEAD.
        assert!(
            CommsMlsEngine::import_encrypted_storage(
                pen,
                alice_sk.clone(),
                room_id,
                RoomScope::PenWide,
                &blob,
            )
            .is_err()
        );
        assert!(
            CommsMlsEngine::import_encrypted_storage(
                pen,
                alice_sk.clone(),
                room_id,
                RoomScope::DirectMessage,
                &blob,
            )
            .is_err()
        );
        assert!(
            CommsMlsEngine::import_encrypted_storage(pen, alice_sk.clone(), room_id, sp2, &blob)
                .is_err()
        );

        // Matching scope succeeds.
        let (_reloaded, restored_grp) =
            CommsMlsEngine::import_encrypted_storage(pen, alice_sk, room_id, sp1, &blob)
                .expect("import with matching scope");
        assert_eq!(*restored_grp.scope(), sp1);
    }

    #[test]
    fn s9_ingress_rejects_public_message_wire_format() {
        use openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;

        let pen = GroupId::from_bytes([0xE1; 32]);
        let room_id = MlsRoomId::from_bytes([0xE2; 32]);
        let scope = RoomScope::PenWide;

        let alice = make_engine(pen);
        let auth = AllowSetAuthority::new([(pen, alice.device_pubkey())]);
        let mut alice_group = alice
            .create_room(room_id, scope, &auth)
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
}
