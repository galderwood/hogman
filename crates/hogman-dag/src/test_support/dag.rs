//! Reusable Layer-0 authority log fixture builder ([`DagFixture`]) for unit and integration tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    AddDeviceOp, AuthorityState, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, GroupId, HostShareEntry, HostSharesPayload, HybridKemKeyPair, IssueCertGrantOp, LogOp,
    PROTOCOL_VERSION, RevokeDeviceOp, RotateOwnerOp, SigAlg, SignedDirectorySnapshot,
    SignedHostShares, SignedLogEntry, UnsignedLogEntry, WrapAlg, WrappedGmk, compute_key_commit,
    compute_owner_ek_hash, encrypt_and_sign_host_shares, encrypt_directory, sign_acme_owner_rotate,
    sign_acme_root_grant, sign_device_pop, sign_epoch_freshness_attestation,
    sign_genesis_freshness_attestation, wrap_gmk,
};

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs() as i64
}

/// Device credentials and Layer-0 [`SignedLogEntry`] produced by [`DagFixture::add_device`]
/// or [`DagFixture::add_device_with_key`].
#[derive(Clone)]
pub struct AddedDevice {
    pub sk: Ed25519SecretKey,
    pub pk: Ed25519PublicKey,
    pub kem: HybridKemKeyPair,
    pub entry: SignedLogEntry,
}

impl fmt::Debug for AddedDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddedDevice")
            .field("pk", &self.pk)
            .field("entry_seq", &self.entry.body.seq)
            .finish_non_exhaustive()
    }
}

/// Stateful Layer-0 authority log fixture wrapping a valid pen genesis, owner + recovery keys,
/// initial device + hybrid KEM, live `GMK`, [`AuthorityState`], [`DirectorySnapshot`], and log
/// entry history.
pub struct DagFixture {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub owner_sk: Ed25519SecretKey,
    pub owner_pk: Ed25519PublicKey,
    pub owner_kem: Option<HybridKemKeyPair>,
    pub rec_bundle: GeneratedRecoveryBundle,
    pub initial_device_sk: Ed25519SecretKey,
    pub initial_device_pk: Ed25519PublicKey,
    pub initial_device_kem: HybridKemKeyPair,
    pub gmk: Gmk,
    pub state: AuthorityState,
    pub directory: DirectorySnapshot,
    pub directory_seq: u64,
    pub entries: Vec<SignedLogEntry>,
    /// Per-device `WrappedGmk` blobs produced by the most recent GMK rotation
    /// (`revoke_device` or `rotate_owner`) for every remaining active device.
    pub last_wraps: BTreeMap<Ed25519PublicKey, WrappedGmk>,
}

impl fmt::Debug for DagFixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DagFixture")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("owner_pk", &self.owner_pk)
            .field("has_owner_kem", &self.owner_kem.is_some())
            .field("initial_device_pk", &self.initial_device_pk)
            .field("head_seq", &self.state.head_seq())
            .field("owner_epoch", &self.state.owner_epoch())
            .field("gmk_epoch", &self.state.gmk_epoch())
            .field("directory_seq", &self.directory_seq)
            .field("entries_len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl DagFixture {
    /// Creates a fresh Layer-0 pen fixture with `initial_is_host = false` and `with_owner_ek = false`.
    pub fn new_pen(slug: &str) -> Self {
        Self::new_pen_with_options(slug, false, false)
    }

    /// Creates a fresh Layer-0 pen fixture with explicit `initial_is_host` and `with_owner_ek`
    /// Genesis options.
    pub fn new_pen_with_options(slug: &str, initial_is_host: bool, with_owner_ek: bool) -> Self {
        let owner_sk = Ed25519SecretKey::generate().expect("generate owner sk");
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .expect("generate genesis recovery bundle");

        let (owner_kem, owner_ek, owner_ek_hash) = if with_owner_ek {
            let kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768)
                .expect("generate owner kem");
            let ek = kem.public_key().expect("owner ek");
            let hash = compute_owner_ek_hash(&ek).expect("compute owner_ek_hash");
            (Some(kem), Some(ek), Some(hash))
        } else {
            (None, None, None)
        };

        let initial_device_sk = Ed25519SecretKey::generate().expect("generate initial device sk");
        let initial_device_pk = initial_device_sk.public_key();
        let initial_device_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768)
            .expect("generate initial device kem");
        let initial_device_ek = initial_device_kem
            .public_key()
            .expect("initial device ek");
        let initial_device_pop =
            sign_device_pop(&initial_device_sk, &group_id, &initial_device_ek)
                .expect("sign initial device pop");

        let gmk = Gmk::generate().expect("generate genesis gmk");
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let initial_device_wrap = wrap_gmk(
            &gmk,
            &initial_device_ek,
            &group_id,
            1,
            1,
            &initial_device_pk,
        )
        .expect("wrap genesis gmk for initial device");
        let recovery_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .expect("wrap genesis gmk for recovery");

        let directory = DirectorySnapshot {
            pen_name: slug.to_owned(),
            pen_slug: slug.to_owned(),
            owner_ek,
            ..DirectorySnapshot::default()
        };
        let enc_dir = encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &directory)
            .expect("encrypt genesis directory");

        let freshness_attestation = sign_genesis_freshness_attestation(
            &rec_bundle.sk_recovery,
            group_id,
            unix_now_secs() - 60,
        )
        .expect("sign genesis freshness attestation");

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: initial_device_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek,
                initial_device_pop,
                initial_device_is_host: initial_is_host,
                initial_device_wrap,
                recovery_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation,
                owner_ek_hash,
            })),
        }
        .sign(&owner_sk)
        .expect("sign genesis");

        let state = AuthorityState::from_genesis(genesis.clone()).expect("apply genesis");

        Self {
            group_id,
            pen_slug: slug.to_owned(),
            owner_sk,
            owner_pk,
            owner_kem,
            rec_bundle,
            initial_device_sk,
            initial_device_pk,
            initial_device_kem,
            gmk,
            state,
            directory,
            directory_seq: 0,
            entries: vec![genesis],
            last_wraps: BTreeMap::new(),
        }
    }

    /// Generates a fresh device keypair + hybrid KEM, appends a signed `AddDevice` entry,
    /// applies it to `self.state`, and returns the [`AddedDevice`].
    pub fn add_device(&mut self, is_host: bool) -> AddedDevice {
        let sk = Ed25519SecretKey::generate().expect("generate device sk");
        self.add_device_with_key(sk, is_host)
    }

    /// Appends a signed `AddDevice` entry for an explicit device signing key `sk`,
    /// applies it to `self.state`, and returns the [`AddedDevice`].
    pub fn add_device_with_key(&mut self, sk: Ed25519SecretKey, is_host: bool) -> AddedDevice {
        let pk = sk.public_key();
        let kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768)
            .expect("generate device kem");
        let ek = kem.public_key().expect("device ek");
        let pop = sign_device_pop(&sk, &self.group_id, &ek).expect("sign device pop");
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &pk,
        )
        .expect("wrap gmk for added device");

        let entry = self.sign_owner_op(
            Some(WrapAlg::X25519MlKem768),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        );
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply AddDevice");
        self.entries.push(entry.clone());

        AddedDevice { sk, pk, kem, entry }
    }

    /// Revokes `target`, rotates `self.gmk`, wraps the new `GMK` for all remaining active devices
    /// (stored in `self.last_wraps`), applies the `RevokeDevice` entry to `self.state`, and
    /// returns the signed entry.
    pub fn revoke_device(&mut self, target: Ed25519PublicKey) -> SignedLogEntry {
        let new_gmk = Gmk::generate().expect("generate rotated gmk");
        let owner_epoch = self.state.owner_epoch();
        let new_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_seq = self.state.head_seq() + 1;
        let key_commit = compute_key_commit(&self.group_id, owner_epoch, new_gmk_epoch, &new_gmk);
        let recovery_wrap = wrap_gmk(
            &new_gmk,
            &self.rec_bundle.ek_recovery,
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .expect("wrap rotated gmk for recovery");

        self.directory.members.remove(&target);
        let enc_dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            next_seq,
            &self.owner_pk,
            &self.directory,
        )
        .expect("encrypt directory for revoke");

        let entry = self.sign_owner_op(
            Some(WrapAlg::X25519MlKem768),
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: new_gmk_epoch,
                key_commit,
                recovery_wrap,
                directory: enc_dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        );
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply RevokeDevice");
        self.gmk = new_gmk;
        self.directory_seq = 0;
        self.last_wraps = self.wrap_current_gmk_for_active_devices();
        self.entries.push(entry.clone());
        entry
    }

    /// Executes a recovery-signed `RotateOwner` to `new_owner_sk`, rotates `self.gmk`, updates
    /// `self.owner_sk` / `self.owner_pk`, wraps the new `GMK` for all active devices (stored in
    /// `self.last_wraps`), applies the entry, and returns it.
    pub fn rotate_owner(&mut self, new_owner_sk: Ed25519SecretKey) -> SignedLogEntry {
        let new_owner_pk = new_owner_sk.public_key();
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let new_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_seq = self.state.head_seq() + 1;
        let new_gmk = Gmk::generate().expect("generate rotated gmk");
        let key_commit =
            compute_key_commit(&self.group_id, new_owner_epoch, new_gmk_epoch, &new_gmk);
        let recovery_wrap = wrap_gmk(
            &new_gmk,
            &self.rec_bundle.ek_recovery,
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .expect("wrap rotated gmk for recovery");

        self.directory.owner_ek = None;
        let enc_dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            next_seq,
            &self.rec_bundle.pk_recovery,
            &self.directory,
        )
        .expect("encrypt directory for rotate_owner");

        let ns1_rotate_sig = sign_acme_owner_rotate(
            &self.rec_bundle.sk_recovery,
            &self.group_id,
            new_owner_epoch,
            &new_owner_pk,
        );
        let freshness_attestation = sign_epoch_freshness_attestation(
            &self.rec_bundle.sk_recovery,
            self.group_id,
            new_owner_epoch,
            self.state.recovery_epoch(),
            self.state.head_seq(),
            *self.state.head_hash().as_bytes(),
            unix_now_secs() - 60,
        )
        .expect("sign rotate_owner freshness attestation");

        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: next_seq,
            prev_hash: self.state.head_hash(),
            owner_epoch: new_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: new_gmk_epoch,
                key_commit,
                recovery_wrap,
                directory: enc_dir,
                ns1_rotate_sig,
                freshness_attestation,
                owner_ek_hash: None,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .expect("sign RotateOwner");

        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply RotateOwner");
        self.owner_sk = new_owner_sk;
        self.owner_pk = new_owner_pk;
        self.owner_kem = None;
        self.gmk = new_gmk;
        self.directory_seq = 0;
        self.last_wraps = self.wrap_current_gmk_for_active_devices();
        self.entries.push(entry.clone());
        entry
    }

    /// Emits and applies an `EmitCheckpoint` entry together with its matching [`CheckpointBlob`].
    pub fn emit_checkpoint(&mut self) -> (SignedLogEntry, CheckpointBlob) {
        let blob = self
            .state
            .build_checkpoint_blob()
            .expect("build checkpoint blob");
        let checkpoint_blob_hash = blob.blob_hash().expect("hash checkpoint blob");
        let entry = self.sign_owner_op(
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash,
            }),
        );
        self.state
            .apply_entry(entry.clone(), Some(blob.clone()))
            .expect("apply EmitCheckpoint");
        self.entries.push(entry.clone());
        (entry, blob)
    }

    /// Issues and applies an `IssueCertGrant` entry for `host_pk` expiring `ttl_secs` from now.
    pub fn issue_grant(
        &mut self,
        host_pk: Ed25519PublicKey,
        ttl_secs: i64,
    ) -> (GrantId, SignedLogEntry) {
        let grant_id = GrantId::generate().expect("generate grant id");
        let expires_at_unix = unix_now_secs().saturating_add(ttl_secs);
        let ns1_grant_sig = sign_acme_root_grant(
            &self.owner_sk,
            &self.group_id,
            self.state.owner_epoch(),
            &grant_id,
            &host_pk,
            expires_at_unix,
        );
        let entry = self.sign_owner_op(
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        );
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply IssueCertGrant");
        self.entries.push(entry.clone());
        (grant_id, entry)
    }

    /// Increments `self.directory_seq`, encrypts `self.directory` under `self.gmk`, signs it
    /// under `self.owner_sk`, and returns the [`SignedDirectorySnapshot`].
    pub fn signed_directory(&mut self) -> SignedDirectorySnapshot {
        self.directory_seq += 1;
        SignedDirectorySnapshot::sign(
            &self.owner_sk,
            self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            self.directory_seq,
            &self.gmk,
            &self.directory,
        )
        .expect("sign directory snapshot")
    }

    /// Encrypts and signs a [`SignedHostShares`] payload for `host_sk` at `seq` under the current
    /// `self.gmk` and `gmk_epoch`.
    pub fn host_shares(
        &self,
        host_sk: &Ed25519SecretKey,
        seq: u64,
        shares: Vec<HostShareEntry>,
    ) -> SignedHostShares {
        let payload = HostSharesPayload {
            group_id: self.group_id,
            host_pubkey: host_sk.public_key(),
            gmk_epoch: self.state.gmk_epoch(),
            shares_seq: seq,
            shares,
        };
        encrypt_and_sign_host_shares(&self.gmk, host_sk, &payload)
            .expect("encrypt and sign host shares")
    }

    /// Escape hatch: signs an arbitrary owner-authored [`LogOp`] at `head_seq + 1` without
    /// mutating `self.state` (suitable for custom or negative test entries).
    pub fn sign_owner_op(&self, wrap_alg: Option<WrapAlg>, op: LogOp) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg,
            op,
        }
        .sign(&self.owner_sk)
        .expect("sign owner op")
    }

    /// Wraps the current `self.gmk` for every active device in `self.state`.
    pub fn wrap_current_gmk_for_active_devices(&self) -> BTreeMap<Ed25519PublicKey, WrappedGmk> {
        let mut wraps = BTreeMap::new();
        for (&pk, dev) in self.state.active_devices() {
            let wrapped = wrap_gmk(
                &self.gmk,
                &dev.ek,
                &self.group_id,
                self.state.owner_epoch(),
                self.state.gmk_epoch(),
                &pk,
            )
            .expect("wrap gmk for active device");
            wraps.insert(pk, wrapped);
        }
        wraps
    }
}
