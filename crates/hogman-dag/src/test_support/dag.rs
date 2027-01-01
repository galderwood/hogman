//! Reusable Layer-0 authority log fixture builder ([`DagFixture`]) for unit and integration tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    AddDeviceOp, AuthorityState, CheckpointBlob, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EmitCheckpointOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, GroupId, HostShareEntry, HostSharesPayload, HybridKemKeyPair, IssueCertGrantOp, LogOp,
    PROTOCOL_VERSION, RelinkOp, RevokeDeviceOp, RevokeGrantOp, RotateOwnerOp, RotateRecoveryKeyOp,
    SetDeviceHostOp, SigAlg, SignedDirectorySnapshot, SignedHostShares, SignedLogEntry,
    UnsignedLogEntry, WrapAlg, WrappedGmk, compute_key_commit, compute_owner_ek_hash,
    encrypt_and_sign_host_shares, encrypt_directory, sign_acme_owner_rotate,
    sign_acme_recovery_rotate, sign_acme_root_grant, sign_device_pop,
    sign_epoch_freshness_attestation, sign_genesis_freshness_attestation, wrap_gmk,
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
        Self::new_pen_with_builder(
            slug,
            initial_is_host,
            with_owner_ek,
            |_| Ed25519SecretKey::generate().expect("generate initial device sk"),
            |_, _, _, _| {},
        )
    }

    /// Creates a fresh Layer-0 pen fixture allowing callers to derive the initial device signing
    /// key from the generated [`GroupId`] and customize the Genesis [`DirectorySnapshot`] before
    /// it is encrypted into the Genesis entry.
    pub fn new_pen_with_builder<F, D>(
        slug: &str,
        initial_is_host: bool,
        with_owner_ek: bool,
        make_initial_device_sk: F,
        customize_directory: D,
    ) -> Self
    where
        F: FnOnce(&GroupId) -> Ed25519SecretKey,
        D: FnOnce(&mut DirectorySnapshot, &Ed25519SecretKey, &GroupId, &Ed25519PublicKey),
    {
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

        let initial_device_sk = make_initial_device_sk(&group_id);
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

        let mut directory = DirectorySnapshot {
            pen_name: slug.to_owned(),
            pen_slug: slug.to_owned(),
            owner_ek,
            ..DirectorySnapshot::default()
        };
        customize_directory(&mut directory, &owner_sk, &group_id, &initial_device_pk);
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

    /// Returns the Genesis [`SignedLogEntry`] (entry at `seq = 1`).
    pub fn genesis_entry(&self) -> &SignedLogEntry {
        &self.entries[0]
    }

    /// Returns the Genesis entry hash.
    pub fn genesis_hash(&self) -> EntryHash {
        self.state.genesis_hash()
    }

    /// Builds a signed `AddDevice` entry for `(dev_sk, dev_kem)` authored by `signer_sk` without
    /// mutating `self.state`.
    pub fn build_add_device_entry(
        &self,
        signer_sk: &Ed25519SecretKey,
        dev_sk: &Ed25519SecretKey,
        dev_kem: &HybridKemKeyPair,
        is_host: bool,
    ) -> SignedLogEntry {
        let pk = dev_sk.public_key();
        let ek = dev_kem.public_key().expect("device ek");
        let pop = sign_device_pop(dev_sk, &self.group_id, &ek).expect("sign device pop");
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &pk,
        )
        .expect("wrap gmk for added device");

        self.sign_as(
            signer_sk,
            Some(ek.wrap_alg),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        )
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
        let entry = self.build_add_device_entry(&self.owner_sk, &sk, &kem, is_host);
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply AddDevice");
        self.entries.push(entry.clone());

        AddedDevice { sk, pk, kem, entry }
    }

    /// Builds a [`RevokeDeviceOp`] + rotated [`Gmk`] for `target` and `additional` without
    /// mutating `self.state`.
    pub fn build_revoke_device_op(
        &self,
        target: Ed25519PublicKey,
        additional: BTreeSet<Ed25519PublicKey>,
    ) -> (RevokeDeviceOp, Gmk) {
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

        let mut dir = self.directory.clone();
        dir.members.remove(&target);
        for pk in &additional {
            dir.members.remove(pk);
        }
        let enc_dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            next_seq,
            &self.owner_pk,
            &dir,
        )
        .expect("encrypt directory for revoke");

        (
            RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: new_gmk_epoch,
                key_commit,
                recovery_wrap,
                directory: enc_dir,
                additional_device_pubkeys: additional,
            },
            new_gmk,
        )
    }

    /// Revokes `target` and `additional` in one atomic `RevokeDevice` entry, rotates `self.gmk`,
    /// wraps the new `GMK` for remaining active devices (stored in `self.last_wraps`), applies the
    /// entry to `self.state`, and returns it.
    pub fn revoke_devices(
        &mut self,
        target: Ed25519PublicKey,
        additional: BTreeSet<Ed25519PublicKey>,
    ) -> SignedLogEntry {
        let (op, new_gmk) = self.build_revoke_device_op(target, additional.clone());
        let entry = self.sign_owner_op(
            Some(self.state.ek_recovery().wrap_alg),
            LogOp::RevokeDevice(Box::new(op)),
        );
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply RevokeDevice");
        self.directory.members.remove(&target);
        for pk in &additional {
            self.directory.members.remove(pk);
        }
        self.gmk = new_gmk;
        self.directory_seq = 0;
        self.last_wraps = self.wrap_current_gmk_for_active_devices();
        self.entries.push(entry.clone());
        entry
    }

    /// Revokes `target`, rotates `self.gmk`, wraps the new `GMK` for all remaining active devices
    /// (stored in `self.last_wraps`), applies the `RevokeDevice` entry to `self.state`, and
    /// returns the signed entry.
    pub fn revoke_device(&mut self, target: Ed25519PublicKey) -> SignedLogEntry {
        self.revoke_devices(target, BTreeSet::new())
    }

    /// Builds a recovery-signed `RotateOwner` entry anchored at `(parent_seq, prev_hash)` without
    /// mutating `self.state`.
    pub fn build_rotate_owner_at(
        &self,
        parent_seq: u64,
        prev_hash: EntryHash,
        new_owner_pk: Ed25519PublicKey,
        revoked: BTreeSet<Ed25519PublicKey>,
        owner_ek_hash: Option<[u8; 32]>,
    ) -> (SignedLogEntry, Gmk) {
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let new_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_seq = parent_seq + 1;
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

        let mut dir = self.directory.clone();
        dir.owner_ek = None;
        let enc_dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            next_seq,
            &self.rec_bundle.pk_recovery,
            &dir,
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
            parent_seq,
            *prev_hash.as_bytes(),
            unix_now_secs() - 60,
        )
        .expect("sign rotate_owner freshness attestation");

        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: next_seq,
            prev_hash,
            owner_epoch: new_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(self.rec_bundle.ek_recovery.wrap_alg),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: revoked,
                gmk_epoch: new_gmk_epoch,
                key_commit,
                recovery_wrap,
                directory: enc_dir,
                ns1_rotate_sig,
                freshness_attestation,
                owner_ek_hash,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .expect("sign RotateOwner");

        (entry, new_gmk)
    }

    /// Executes a recovery-signed `RotateOwner` to `new_owner_sk` with explicit `revoked` devices
    /// and `owner_ek_hash`, rotates `self.gmk`, updates `self.owner_sk`/`self.owner_pk`, wraps
    /// `self.gmk` for remaining active devices (stored in `self.last_wraps`), applies the entry,
    /// and returns it.
    pub fn rotate_owner_with_options(
        &mut self,
        new_owner_sk: Ed25519SecretKey,
        revoked: BTreeSet<Ed25519PublicKey>,
        owner_ek_hash: Option<[u8; 32]>,
    ) -> SignedLogEntry {
        let new_owner_pk = new_owner_sk.public_key();
        let (entry, new_gmk) = self.build_rotate_owner_at(
            self.state.head_seq(),
            self.state.head_hash(),
            new_owner_pk,
            revoked,
            owner_ek_hash,
        );
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply RotateOwner");
        self.owner_sk = new_owner_sk;
        self.owner_pk = new_owner_pk;
        self.owner_kem = None;
        self.directory.owner_ek = None;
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
        self.rotate_owner_with_options(new_owner_sk, BTreeSet::new(), None)
    }

    /// Builds a fresh recovery bundle and matching [`RotateRecoveryKeyOp`] + rotated [`Gmk`]
    /// without mutating `self.state`.
    pub fn build_rotate_recovery_op(&self) -> (GeneratedRecoveryBundle, RotateRecoveryKeyOp, Gmk) {
        let new_rec_epoch = self.state.recovery_epoch() + 1;
        let new_rec = GeneratedRecoveryBundle::generate(
            &self.group_id,
            new_rec_epoch,
            WrapAlg::X25519MlKem768,
        )
        .expect("generate rotated recovery bundle");
        let new_gmk = Gmk::generate().expect("generate rotated gmk");
        let owner_epoch = self.state.owner_epoch();
        let new_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_seq = self.state.head_seq() + 1;
        let key_commit = compute_key_commit(&self.group_id, owner_epoch, new_gmk_epoch, &new_gmk);
        let recovery_wrap = wrap_gmk(
            &new_gmk,
            &new_rec.ek_recovery,
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            &new_rec.pk_recovery,
        )
        .expect("wrap rotated gmk for new recovery key");
        let enc_dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            next_seq,
            &self.owner_pk,
            &self.directory,
        )
        .expect("encrypt directory for rotate_recovery");
        let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
            &self.owner_sk,
            &self.rec_bundle.sk_recovery,
            &self.group_id,
            owner_epoch,
            new_rec_epoch,
            &new_rec.pk_recovery,
        );
        let freshness_attestation = sign_epoch_freshness_attestation(
            &new_rec.sk_recovery,
            self.group_id,
            owner_epoch,
            new_rec_epoch,
            self.state.head_seq(),
            *self.state.head_hash().as_bytes(),
            unix_now_secs() - 60,
        )
        .expect("sign rotate_recovery freshness attestation");

        let op = RotateRecoveryKeyOp {
            new_recovery_epoch: new_rec_epoch,
            pk_recovery_new: new_rec.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: new_rec.ek_recovery.clone(),
            enc_dk_recovery_new: new_rec.enc_dk_recovery.clone(),
            gmk_epoch: new_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
            ns1_recovery_rotate_owner_sig: owner_sig,
            ns1_recovery_rotate_old_sig: old_rec_sig,
            freshness_attestation,
        };
        (new_rec, op, new_gmk)
    }

    /// Executes a dual-signed `RotateRecoveryKey`, rotates `self.gmk`, replaces `self.rec_bundle`
    /// with the newly generated bundle, wraps `self.gmk` for active devices, and returns
    /// `(previous_rec_bundle, entry)`.
    pub fn rotate_recovery(&mut self) -> (GeneratedRecoveryBundle, SignedLogEntry) {
        let (new_rec, op, new_gmk) = self.build_rotate_recovery_op();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: op.new_recovery_epoch,
            author: self.owner_pk,
            co_signer: Some(self.rec_bundle.pk_recovery),
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateRecoveryKey(Box::new(op)),
        }
        .co_sign(&self.owner_sk, &self.rec_bundle.sk_recovery)
        .expect("co-sign RotateRecoveryKey");
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply RotateRecoveryKey");
        let prev_rec = std::mem::replace(&mut self.rec_bundle, new_rec);
        self.gmk = new_gmk;
        self.directory_seq = 0;
        self.last_wraps = self.wrap_current_gmk_for_active_devices();
        self.entries.push(entry.clone());
        (prev_rec, entry)
    }

    /// Builds a [`RelinkOp`] + rotated [`Gmk`] replacing `old_pk` with `(new_sk, new_kem)`
    /// without mutating `self.state`.
    pub fn build_relink_op(
        &self,
        old_pk: Ed25519PublicKey,
        new_sk: &Ed25519SecretKey,
        new_kem: &HybridKemKeyPair,
        is_host: bool,
    ) -> (RelinkOp, Gmk) {
        let new_gmk = Gmk::generate().expect("generate relink gmk");
        let owner_epoch = self.state.owner_epoch();
        let new_gmk_epoch = self.state.gmk_epoch() + 1;
        let next_seq = self.state.head_seq() + 1;
        let key_commit = compute_key_commit(&self.group_id, owner_epoch, new_gmk_epoch, &new_gmk);
        let recovery_wrap = wrap_gmk(
            &new_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            &self.state.pk_recovery(),
        )
        .expect("wrap relink gmk for recovery");
        let enc_dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            owner_epoch,
            new_gmk_epoch,
            next_seq,
            &self.owner_pk,
            &self.directory,
        )
        .expect("encrypt directory for relink");
        let new_ek = new_kem.public_key().expect("new device ek");
        let new_pop = sign_device_pop(new_sk, &self.group_id, &new_ek).expect("sign new pop");
        (
            RelinkOp {
                old_device_pubkey: old_pk,
                new_device_pubkey: new_sk.public_key(),
                new_device_key_alg: SigAlg::Ed25519,
                new_device_ek: new_ek,
                new_device_pop: new_pop,
                is_host,
                gmk_epoch: new_gmk_epoch,
                key_commit,
                recovery_wrap,
                directory: enc_dir,
            },
            new_gmk,
        )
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

    /// Builds a signed `IssueCertGrant` entry authored by `signer_sk` without mutating
    /// `self.state`.
    pub fn build_issue_grant_entry(
        &self,
        signer_sk: &Ed25519SecretKey,
        host_pk: Ed25519PublicKey,
        grant_id: GrantId,
        expires_at_unix: i64,
    ) -> SignedLogEntry {
        let ns1_grant_sig = sign_acme_root_grant(
            signer_sk,
            &self.group_id,
            self.state.owner_epoch(),
            &grant_id,
            &host_pk,
            expires_at_unix,
        );
        self.sign_as(
            signer_sk,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        )
    }

    /// Issues and applies an `IssueCertGrant` entry with explicit `grant_id` and `expires_at_unix`.
    pub fn issue_grant_with_id(
        &mut self,
        host_pk: Ed25519PublicKey,
        grant_id: GrantId,
        expires_at_unix: i64,
    ) -> SignedLogEntry {
        let entry = self.build_issue_grant_entry(&self.owner_sk, host_pk, grant_id, expires_at_unix);
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply IssueCertGrant");
        self.entries.push(entry.clone());
        entry
    }

    /// Issues and applies an `IssueCertGrant` entry for `host_pk` expiring `ttl_secs` from now.
    pub fn issue_grant(
        &mut self,
        host_pk: Ed25519PublicKey,
        ttl_secs: i64,
    ) -> (GrantId, SignedLogEntry) {
        let grant_id = GrantId::generate().expect("generate grant id");
        let expires_at_unix = unix_now_secs().saturating_add(ttl_secs);
        let entry = self.issue_grant_with_id(host_pk, grant_id, expires_at_unix);
        (grant_id, entry)
    }

    /// Issues and applies an `IssueCertGrant` entry for `host_pk` stamped with
    /// [`crate::CERT_GRANT_NO_EXPIRY_UNIX`] (D-135 Design A: valid until revoked).
    pub fn issue_grant_no_expiry(
        &mut self,
        host_pk: Ed25519PublicKey,
    ) -> (GrantId, SignedLogEntry) {
        let grant_id = GrantId::generate().expect("generate grant id");
        let entry = self.issue_grant_with_id(host_pk, grant_id, crate::CERT_GRANT_NO_EXPIRY_UNIX);
        (grant_id, entry)
    }

    /// Applies an owner-signed `RevokeGrant` entry for `grant_id`.
    pub fn revoke_grant(&mut self, grant_id: GrantId) -> SignedLogEntry {
        let entry = self.sign_owner_op(None, LogOp::RevokeGrant(RevokeGrantOp { grant_id }));
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply RevokeGrant");
        self.entries.push(entry.clone());
        entry
    }

    /// Applies an owner-signed `SetDeviceHost` entry for `device_pubkey`.
    pub fn set_device_host(
        &mut self,
        device_pubkey: Ed25519PublicKey,
        is_host: bool,
    ) -> SignedLogEntry {
        let entry = self.sign_owner_op(
            None,
            LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey,
                is_host,
            }),
        );
        self.state
            .apply_entry(entry.clone(), None)
            .expect("apply SetDeviceHost");
        self.entries.push(entry.clone());
        entry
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

    /// Escape hatch: signs an arbitrary [`LogOp`] as `signer_sk` at `head_seq + 1` using explicit
    /// `sig_alg` and `wrap_alg` without mutating `self.state`.
    pub fn sign_next_with_algs(
        &self,
        signer_sk: &Ed25519SecretKey,
        sig_alg: SigAlg,
        wrap_alg: Option<WrapAlg>,
        op: LogOp,
    ) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: signer_sk.public_key(),
            co_signer: None,
            sig_alg,
            wrap_alg,
            op,
        }
        .sign(signer_sk)
        .expect("sign entry")
    }

    /// Escape hatch: signs an arbitrary [`LogOp`] as `signer_sk` (`SigAlg::Ed25519`) at
    /// `head_seq + 1` without mutating `self.state`.
    pub fn sign_as(
        &self,
        signer_sk: &Ed25519SecretKey,
        wrap_alg: Option<WrapAlg>,
        op: LogOp,
    ) -> SignedLogEntry {
        self.sign_next_with_algs(signer_sk, SigAlg::Ed25519, wrap_alg, op)
    }

    /// Escape hatch: signs an arbitrary owner-authored [`LogOp`] at `head_seq + 1` without
    /// mutating `self.state` (suitable for custom or negative test entries).
    pub fn sign_owner_op(&self, wrap_alg: Option<WrapAlg>, op: LogOp) -> SignedLogEntry {
        self.sign_as(&self.owner_sk, wrap_alg, op)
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
