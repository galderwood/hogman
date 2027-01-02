//! Headless two-phase Pen Genesis (`prepare_pen_genesis` -> display recovery phrase ->
//! `commit_local_pen_genesis` -> `publish_pen_genesis_to_registry` -> `issue_founding_host_grant`)
//! and local offline-pen registration (`register_local_pen`), shared between `hogman init` and
//! `hogman pen register` (`#4816`, `V2`, `D-98`).

use std::fmt;

use anyhow::bail;
use url::Url;
use zeroize::Zeroizing;

use hogman_client_core::sanitize_cli_display;
use hogman_client_core::signup_client::admit_pen_via_signup_with_proxy;
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey,
    EntryHash, FreshnessAttestation, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GroupId,
    HybridKemKeyPair, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION, PenSlugBinding,
    SigAlg, SignedDirectorySnapshot, SignedLogEntry, SignupAdmissionVoucher, UnsignedLogEntry,
    WrapAlg, compute_key_commit, compute_owner_ek_hash, derive_pen_transport_key,
    encrypt_directory, sign_acme_root_grant, sign_device_pop, sign_genesis_freshness_attestation,
    sign_pen_slug_binding, validate_directory_display_str, wrap_gmk,
};

use crate::ops::{
    apply_pinned_relay_hint, canonical_relay_url_str, collect_directory_relay_urls,
    ensure_owner_ek_on_directory, generate_nonzero_member_id, load_or_init_master_seed,
    load_owner_secret_key, load_verified_pen_gmk, mint_freshness_attestation_for_state,
    parse_and_validate_relays, resolve_pen, store_device_hybrid_kem, store_owner_kem_keypair,
    store_pen_gmk, unix_now_secs,
};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{
    ClientStore, HotKeychainStore, KeySyncPolicy, OwnerCustodyKind, OwnerKeySlot, OwnerKeyVault,
    OwnerKeyVaultStore, PenClientRecord, PenLifecycleStatus,
    assert_owner_transport_key_separation, is_loopback_control_plane_host,
    seal_active_hgo1_bundle, validate_control_plane_url,
};

/// Admission credential passed to [`register_local_pen`] or `hogman init`.
pub enum PenAdmissionInput {
    None,
    Voucher(SignupAdmissionVoucher),
    ClaimCode {
        code: Zeroizing<String>,
        email: Option<String>,
        signup_url: Url,
    },
}

impl fmt::Debug for PenAdmissionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("PenAdmissionInput::None"),
            Self::Voucher(v) => f.debug_tuple("PenAdmissionInput::Voucher").field(v).finish(),
            Self::ClaimCode { signup_url, .. } => {
                write!(f, "PenAdmissionInput::ClaimCode(signup_url={signup_url}, <redacted>)")
            }
        }
    }
}

/// Validates `--relay` URLs for Pen Genesis, returning `(dir_relay_urls, owner_signed_relays)`.
pub fn validate_genesis_relays(
    relays: &[Url],
    allow_insecure_http: bool,
) -> anyhow::Result<(Vec<String>, Vec<Url>)> {
    for relay in relays {
        validate_control_plane_url("relay", relay, allow_insecure_http)?;
    }
    if relays.len() > hogman_dag::MAX_DIRECTORY_RELAY_URLS {
        bail!(
            "too many --relay URLs: got {}, maximum allowed is {}",
            relays.len(),
            hogman_dag::MAX_DIRECTORY_RELAY_URLS
        );
    }
    let dir_relay_urls = if allow_insecure_http {
        let signable: Vec<Url> = relays
            .iter()
            .filter(|u| !(u.scheme() == "http" && is_loopback_control_plane_host(u)))
            .cloned()
            .collect();
        collect_directory_relay_urls(&signable)?
    } else {
        collect_directory_relay_urls(relays)?
    };
    let owner_signed_relays = if dir_relay_urls.is_empty() {
        Vec::new()
    } else {
        parse_and_validate_relays(&dir_relay_urls, false)?
    };
    let all_relay_strs: Vec<String> = relays.iter().map(Url::to_string).collect();
    parse_and_validate_relays(&all_relay_strs, allow_insecure_http)?;
    Ok((dir_relay_urls, owner_signed_relays))
}

/// Pre-admission identity generated prior to signup code redemption so the deterministic
/// `GroupId` can be bound into the admission voucher before constructing Genesis.
pub struct GenesisKeyDraft {
    pub sk_owner: Ed25519SecretKey,
    pub group_id: GroupId,
    pub rec_bundle: GeneratedRecoveryBundle,
    pub sk_transport: Ed25519SecretKey,
}

impl fmt::Debug for GenesisKeyDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GenesisKeyDraft(group_id={}, <redacted>)", self.group_id.to_hex())
    }
}

impl GenesisKeyDraft {
    pub fn generate(hot: &dyn HotKeychainStore) -> anyhow::Result<Self> {
        let sk_owner = Ed25519SecretKey::generate()?;
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )?;
        let master_seed = load_or_init_master_seed(hot)?;
        let sk_transport = derive_pen_transport_key(&master_seed, &group_id);
        assert_owner_transport_key_separation(&sk_owner, &sk_transport)?;
        Ok(Self {
            sk_owner,
            group_id,
            rec_bundle,
            sk_transport,
        })
    }
}

/// Parameters for [`prepare_pen_genesis`].
pub struct PenGenesisParams {
    pub pen_slug: String,
    pub display_name: Option<String>,
    pub apex: String,
    pub handle: String,
    pub device_name: String,
    pub registry: Url,
    pub relays: Vec<Url>,
    pub dir_relay_urls: Vec<String>,
    pub owner_signed_relays: Vec<Url>,
    pub enable_hosting: bool,
    pub admission_voucher: Option<SignupAdmissionVoucher>,
    pub owner_vault_password: Option<Zeroizing<String>>,
}

impl fmt::Debug for PenGenesisParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PenGenesisParams(pen={}, registry={}, locked={})",
            self.pen_slug,
            self.registry,
            self.owner_vault_password.is_some()
        )
    }
}

/// Verified, in-memory Pen Genesis bundle ready for two-phase commit:
/// callers MUST display [`Self::recovery_phrase`] before calling [`commit_local_pen_genesis`]
/// (`#4816`).
pub struct PreparedPenGenesis {
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    pub pen_slug: String,
    pub apex: String,
    pub registry: Url,
    pub relays: Vec<Url>,
    pub owner_signed_relays: Vec<Url>,
    pub enable_hosting: bool,
    pub sk_owner: Ed25519SecretKey,
    pub sk_transport: Ed25519SecretKey,
    pub pk_recovery: Ed25519PublicKey,
    pub owner_kem: HybridKemKeyPair,
    pub dev_kem: HybridKemKeyPair,
    pub gmk: Gmk,
    pub pre_sealed_owner_vault: Option<Zeroizing<Vec<u8>>>,
    pub owner_key_custody: OwnerCustodyKind,
    pub pen_slug_binding: PenSlugBinding,
    pub admission_voucher: Option<SignupAdmissionVoucher>,
    pub freshness_att: FreshnessAttestation,
    pub dir_snap: Option<DirectorySnapshot>,
    pub genesis: SignedLogEntry,
    pub state: AuthorityState,
    recovery_phrase: Zeroizing<String>,
}

impl fmt::Debug for PreparedPenGenesis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PreparedPenGenesis(group_id={}, pen={}, custody={}, <redacted>)",
            self.group_id.to_hex(),
            self.pen_slug,
            self.owner_key_custody.as_str()
        )
    }
}

impl PreparedPenGenesis {
    pub fn recovery_phrase(&self) -> &str {
        &self.recovery_phrase
    }

    pub fn has_admission_voucher(&self) -> bool {
        self.admission_voucher.is_some()
    }
}

/// Constructs, signs, and locally verifies a complete Pen Genesis bundle in memory without
/// writing to disk (phase 1 of `#4816` display-before-persist).
pub fn prepare_pen_genesis(
    draft: GenesisKeyDraft,
    params: PenGenesisParams,
) -> anyhow::Result<PreparedPenGenesis> {
    let display_name = params.display_name.unwrap_or_else(|| params.pen_slug.clone());
    validate_directory_display_str("pen_name", &display_name)?;

    let dev_kem = HybridKemKeyPair::generate()?;
    let dev_ek = dev_kem.public_key()?;
    let dev_pop = sign_device_pop(&draft.sk_transport, &draft.group_id, &dev_ek)?;
    let gmk = Gmk::generate()?;
    let key_commit = compute_key_commit(&draft.group_id, 1, 1, &gmk);
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &draft.group_id, 1, 1, &draft.sk_transport.public_key())?;
    let rec_wrap = wrap_gmk(&gmk, &draft.rec_bundle.ek_recovery, &draft.group_id, 1, 1, &draft.rec_bundle.pk_recovery)?;

    let owner_kem = HybridKemKeyPair::generate()?;
    let owner_ek = owner_kem.public_key()?;
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek)?;

    let pre_sealed_owner_vault = params
        .owner_vault_password
        .as_deref()
        .map(|pw| seal_active_hgo1_bundle(draft.group_id, &draft.sk_owner, Some(&owner_kem), pw))
        .transpose()?;
    let owner_key_custody = if pre_sealed_owner_vault.is_some() {
        OwnerCustodyKind::PasswordSealed
    } else {
        OwnerCustodyKind::PlaintextFile
    };

    let pen_slug_binding = sign_pen_slug_binding(&draft.sk_owner, draft.group_id, 1, &params.pen_slug)?;
    let mut dir_snap = DirectorySnapshot {
        pen_name: display_name,
        pen_slug: params.pen_slug.clone(),
        pen_slug_binding: Some(pen_slug_binding.clone()),
        allowed_relay_urls: params.dir_relay_urls,
        owner_ek: Some(owner_ek),
        ..Default::default()
    };
    dir_snap.members.insert(
        draft.sk_transport.public_key(),
        MemberProfile {
            handle: params.handle,
            device_name: params.device_name,
            member_id: Some(generate_nonzero_member_id()?),
        },
    );
    let enc_dir = encrypt_directory(&gmk, &draft.group_id, 1, 1, 1, &draft.sk_owner.public_key(), &dir_snap)?;
    let genesis_freshness = sign_genesis_freshness_attestation(&draft.rec_bundle.sk_recovery, draft.group_id, unix_now_secs())?;
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: draft.group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: draft.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: draft.sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: draft.rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: draft.rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: draft.rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: draft.sk_transport.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: params.enable_hosting,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: genesis_freshness,
            owner_ek_hash: Some(owner_ek_hash),
        })),
    }
    .sign(&draft.sk_owner)?;

    let state = AuthorityState::from_genesis(genesis.clone())?;
    let genesis_hash = state.genesis_hash();
    state.verify_genesis_and_epoch_pin(&genesis_hash, &draft.sk_owner.public_key(), 1)?;
    state.verify_pen_slug_binding(&pen_slug_binding)?;
    let freshness_att = mint_freshness_attestation_for_state(
        &draft.rec_bundle.sk_recovery,
        &state,
        unix_now_secs(),
    )?;
    let recovery_phrase = draft.rec_bundle.phrase.to_phrase_string();

    Ok(PreparedPenGenesis {
        group_id: draft.group_id,
        genesis_hash,
        pen_slug: params.pen_slug,
        apex: params.apex,
        registry: params.registry,
        relays: params.relays,
        owner_signed_relays: params.owner_signed_relays,
        enable_hosting: params.enable_hosting,
        sk_owner: draft.sk_owner,
        sk_transport: draft.sk_transport,
        pk_recovery: draft.rec_bundle.pk_recovery,
        owner_kem,
        dev_kem,
        gmk,
        pre_sealed_owner_vault,
        owner_key_custody,
        pen_slug_binding,
        admission_voucher: params.admission_voucher,
        freshness_att,
        dir_snap: Some(dir_snap),
        genesis,
        state,
        recovery_phrase,
    })
}

/// Atomically persists pending Genesis (seq=1), keychain slots, owner vault, authority log, and
/// `PenClientRecord` under ONE exclusive `.state.lock` (phase 2 of `#4816`, `V2`, `CC-01`).
pub fn commit_local_pen_genesis(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &OwnerKeyVault,
    prepared: &mut PreparedPenGenesis,
) -> anyhow::Result<()> {
    let group_id = prepared.group_id;
    let mut rec = PenClientRecord::new_active(
        group_id,
        prepared.genesis_hash,
        prepared.pen_slug.clone(),
        prepared.apex.clone(),
        prepared.sk_transport.public_key(),
        prepared.sk_owner.public_key(),
        prepared.pk_recovery,
        prepared.state.owner_epoch(),
        prepared.state.recovery_epoch(),
        prepared.state.gmk_epoch(),
        prepared.state.head_seq(),
        prepared.genesis_hash,
        prepared.registry.clone(),
        prepared.relays.clone(),
        prepared.dir_snap.take(),
    );
    rec.record_verified_authority_head(&prepared.state);
    rec.owner_signed_relay_urls = prepared.owner_signed_relays.clone();
    rec.pen_slug_binding = Some(prepared.pen_slug_binding.clone());
    rec.admission_voucher = prepared.admission_voucher.clone();
    rec.freshness_attestation = Some(prepared.freshness_att.clone());
    rec.is_host = prepared.enable_hosting;
    rec.owner_vault_sealed = prepared.pre_sealed_owner_vault.is_some();
    let gmk_for_keychain = prepared.gmk.clone();
    rec.set_gmk(prepared.gmk.clone())?;
    store.insert_pen_with_authority_log_and_post_commit(rec, &prepared.state, |_rec, root_dir| {
        ClientStore::write_pending_op_locked(root_dir, &prepared.genesis)?;
        if let Some(ref sealed) = prepared.pre_sealed_owner_vault {
            owner.write_sealed_active_owner_vault(group_id, sealed)?;
        } else {
            owner.store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                prepared.sk_owner.as_bytes(),
            )?;
            store_owner_kem_keypair(owner, group_id, &prepared.owner_kem)
                .map_err(|e| crate::CliError::Config(e.to_string()))?;
        }
        store_device_hybrid_kem(hot, group_id, &prepared.dev_kem)
            .map_err(|e| crate::CliError::Config(e.to_string()))?;
        store_pen_gmk(hot, group_id, &gmk_for_keychain)
            .map_err(|e| crate::CliError::Config(e.to_string()))?;
        Ok(())
    })?;
    Ok(())
}

/// Outcome of publishing a newly committed local Genesis to the registry.
#[derive(Debug, Clone)]
pub struct PublishedPenGenesis {
    pub effective_relays: Vec<Url>,
    pub warnings: Vec<String>,
}

fn format_register_failure(
    slug: &str,
    err: impl fmt::Display,
    has_admission_voucher: bool,
    include_local_retry_without_voucher: bool,
) -> anyhow::Error {
    if has_admission_voucher {
        anyhow::anyhow!(
            "could not register pen '{slug}' with the registry: {err}\nPen '{slug}' and its admission voucher were saved locally — retry with `hogman pen register {slug}` before the voucher expires without spending another claim code."
        )
    } else if include_local_retry_without_voucher {
        anyhow::anyhow!(
            "could not register pen '{slug}' with the registry: {err}\nPen '{slug}' was saved locally — retry with `hogman pen register {slug}`."
        )
    } else {
        anyhow::anyhow!("{err}")
    }
}

/// Publishes a committed local Genesis op (seq=1) to `client`, clears the pending op, and adopts
/// validated registry relay URLs when no explicit relays were configured.
pub async fn publish_pen_genesis_to_registry(
    store: &mut ClientStore,
    client: &RegistryClient,
    prepared: &PreparedPenGenesis,
    allow_insecure_http: bool,
) -> anyhow::Result<PublishedPenGenesis> {
    let mut effective_relays = prepared.relays.clone();
    let pre_relay_strs: Vec<String> = effective_relays.iter().map(Url::to_string).collect();
    parse_and_validate_relays(&pre_relay_strs, allow_insecure_http)?;

    let create_resp = client
        .create_pen(
            &prepared.sk_owner,
            &prepared.genesis,
            &[],
            prepared.admission_voucher.as_ref(),
        )
        .await
        .map_err(|err| {
            format_register_failure(&prepared.pen_slug, err, prepared.has_admission_voucher(), true)
        })?;

    let mut warnings = Vec::new();
    if let Err(err) = store.clear_pending_op(&prepared.group_id, prepared.genesis.body.seq) {
        warnings.push(format!(
            "Warning: could not clear pending Genesis op locally ({err}); run `hogman status --sync` once ready."
        ));
    }
    match parse_and_validate_relays(&create_resp.allowed_relay_urls, allow_insecure_http) {
        Ok(registry_relays) if effective_relays.is_empty() && !registry_relays.is_empty() => {
            effective_relays = registry_relays;
            let relays_for_store = effective_relays.clone();
            if let Err(err) = store.mutate_pen_atomic(&prepared.group_id, |u| {
                u.allowed_relay_urls = relays_for_store;
                Ok(())
            }) {
                warnings.push(format!(
                    "Warning: could not save registry relay URLs locally ({err}); run `hogman status --sync` once ready."
                ));
            }
        }
        Ok(_) => {}
        Err(err) => {
            warnings.push(format!(
                "Warning: registry returned invalid relay URL(s) ({err}); ignoring untrusted relay list. Run `hogman status --sync` once connected."
            ));
        }
    }

    Ok(PublishedPenGenesis {
        effective_relays,
        warnings,
    })
}

/// Grants the founding host device a Root-Pen ACME `CertGrant` (`seq=2`, valid until revoked)
/// right after Genesis registration (`D-98`, `D-135`).
pub async fn issue_founding_host_grant(
    store: &mut ClientStore,
    client: &RegistryClient,
    prepared: &mut PreparedPenGenesis,
) -> anyhow::Result<u64> {
    let grant_id = GrantId::generate()?;
    let expires_at_unix = hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX;
    let ns1_grant_sig = sign_acme_root_grant(
        &prepared.sk_owner,
        &prepared.group_id,
        prepared.state.owner_epoch(),
        &grant_id,
        &prepared.sk_transport.public_key(),
        expires_at_unix,
    );
    let grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: prepared.group_id,
        seq: prepared.state.head_seq() + 1,
        prev_hash: prepared.state.head_hash(),
        owner_epoch: prepared.state.owner_epoch(),
        recovery_epoch: prepared.state.recovery_epoch(),
        author: prepared.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: prepared.sk_transport.public_key(),
            expires_at_unix,
            ns1_grant_sig,
        }),
    }
    .sign(&prepared.sk_owner)?;
    prepared.state.apply_entry(grant_entry.clone(), None)?;
    store.persist_pending_op_if_pen_active(&grant_entry)?;
    client
        .append_entry(&prepared.sk_owner, &prepared.group_id, &grant_entry, None, &[])
        .await?;
    store.clear_pending_op(&prepared.group_id, grant_entry.body.seq)?;
    let state_ref = &prepared.state;
    store.mutate_pen_with_locked_post_commit(
        &prepared.group_id,
        Some(state_ref),
        |u| {
            u.record_verified_authority_head(state_ref);
            Ok(())
        },
        |_, _| Ok(()),
    )?;
    Ok(grant_entry.body.seq)
}

/// Outcome returned by [`register_local_pen`].
#[derive(Debug, Clone)]
pub struct RegisterLocalPenOutcome {
    pub group_id: GroupId,
    pub genesis_hash: EntryHash,
    pub pen_slug: String,
    pub plan_tier: String,
    pub voucher_tier: Option<String>,
    pub registry_url: Url,
    pub allowed_relay_urls: Vec<String>,
    pub dir_seq: u64,
    pub has_admission_voucher: bool,
}

/// Human-readable status label for [`PenLifecycleStatus`].
pub fn lifecycle_status_label(status: &PenLifecycleStatus) -> &'static str {
    match status {
        PenLifecycleStatus::Active => "active",
        PenLifecycleStatus::Quarantined { .. } => "quarantined",
        PenLifecycleStatus::Frozen { .. } => "frozen",
        PenLifecycleStatus::PendingDelete { .. } => "pending delete",
    }
}

/// Registers an offline-initialized local pen (`seq=1`) with a registry, handling admission
/// voucher validation or preflight-guarded claim-code redemption, idempotent `POST /v2/pens`,
/// out-of-log `PUT /directory`, and relay pinning (`V2`).
#[allow(clippy::too_many_arguments)]
pub async fn register_local_pen(
    store: &mut ClientStore,
    hot: &dyn HotKeychainStore,
    owner: &dyn OwnerKeyVaultStore,
    pen: &str,
    registry_override: Option<Url>,
    admission_input: PenAdmissionInput,
    proxy: Option<&Url>,
    allow_insecure_http: bool,
) -> anyhow::Result<RegisterLocalPenOutcome> {
    let rec = resolve_pen(store, pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "cannot register pen '{}' while in {} state",
            sanitize_cli_display(&rec.pen_slug),
            lifecycle_status_label(&rec.status)
        );
    }

    let target_registry = registry_override.unwrap_or_else(|| rec.registry_url.clone());
    validate_control_plane_url("registry", &target_registry, allow_insecure_http)?;

    let sk_owner = load_owner_secret_key(owner, rec.group_id)?;
    let pending_genesis = store.load_pending_op(&rec.group_id, 1)?;
    let has_pending_genesis = pending_genesis.is_some();
    let genesis_entry = if let Some(pending) = pending_genesis {
        SignedLogEntry::from_canonical_cbor(&pending.canonical_cbor)?
    } else if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
        local_state.entry(1).cloned().ok_or_else(|| {
            anyhow::anyhow!(
                "local Genesis entry (seq=1) not found in authority log for pen '{}'",
                rec.pen_slug
            )
        })?
    } else {
        bail!(
            "local Genesis entry (seq=1) not found for pen '{}' (initialize locally with `hogman init --offline` first)",
            rec.pen_slug
        );
    };

    let genesis_state = AuthorityState::from_genesis(genesis_entry.clone())?;
    if genesis_state.group_id() != rec.group_id || genesis_state.genesis_hash() != rec.genesis_hash
    {
        bail!(
            "local Genesis entry does not match pinned (group_id, genesis_hash) for pen '{}'",
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != genesis_state.pk_owner()
        || sk_owner.public_key() != rec.genesis_pk_owner
    {
        bail!(
            "local owner key does not match the original owner key for pen '{}'",
            rec.pen_slug
        );
    }
    let gmk = load_verified_pen_gmk(hot, &genesis_state)?;

    if !allow_insecure_http
        && matches!(admission_input, PenAdmissionInput::None)
        && rec.admission_voucher.is_none()
    {
        bail!(
            "online `hogman pen register` requires signup admission: pass --claim-code-stdin (or --claim-code-file <path>), or pass --admission-voucher-file <path> (or HOGMAN_ADMISSION_VOUCHER_FILE)"
        );
    }

    let client =
        RegistryClient::new_with_proxy(target_registry.clone(), allow_insecure_http, proxy)?;

    let (effective_pen_slug, admission_voucher) = match admission_input {
        PenAdmissionInput::None => match rec.admission_voucher.clone() {
            Some(v) => {
                v.validate()?;
                if v.group_id != rec.group_id.to_hex() || v.pen_slug != rec.pen_slug {
                    bail!(
                        "persisted admission voucher does not match pen '{}' ({})",
                        rec.pen_slug,
                        rec.group_id.to_hex()
                    );
                }
                (rec.pen_slug.clone(), Some(v))
            }
            None => (rec.pen_slug.clone(), None),
        },
        PenAdmissionInput::Voucher(voucher) => {
            if voucher.group_id != rec.group_id.to_hex() {
                bail!(
                    "admission voucher group_id '{}' does not match pen '{}' group_id '{}'",
                    sanitize_cli_display(&voucher.group_id),
                    sanitize_cli_display(&rec.pen_slug),
                    sanitize_cli_display(&rec.group_id.to_hex())
                );
            }
            if voucher.pen_slug != rec.pen_slug {
                bail!(
                    "admission voucher pen_slug '{}' does not match local pen_slug '{}'",
                    sanitize_cli_display(&voucher.pen_slug),
                    sanitize_cli_display(&rec.pen_slug)
                );
            }
            (rec.pen_slug.clone(), Some(voucher))
        }
        PenAdmissionInput::ClaimCode {
            code,
            email: norm_email,
            signup_url: s_url,
        } => {
            match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                Ok(Some(_)) => bail!(
                    "pen '{}' is already registered on {} — refusing to spend a new claim code",
                    rec.pen_slug,
                    target_registry
                ),
                Ok(None) => {}
                Err(err) => bail!(
                    "failed checking whether pen '{}' already exists on {} before spending claim code: {err}",
                    rec.pen_slug,
                    target_registry
                ),
            }
            if let Some(ref saved) = rec.admission_voucher
                && saved.validate().is_ok()
                && saved.group_id == rec.group_id.to_hex()
                && unix_now_secs() <= saved.expires_at
            {
                bail!(
                    "pen '{}' already has an unexpired saved admission voucher; retry `hogman pen register {}` without a claim code to reuse it",
                    rec.pen_slug,
                    rec.pen_slug
                );
            }
            let admitted = admit_pen_via_signup_with_proxy(
                &s_url,
                &code,
                &rec.group_id,
                &rec.pen_slug,
                norm_email.as_deref(),
                proxy,
            )
            .await?;
            (admitted.pen, Some(admitted.voucher))
        }
    };

    let pen_slug_binding = sign_pen_slug_binding(
        &sk_owner,
        rec.group_id,
        genesis_state.owner_epoch(),
        &effective_pen_slug,
    )?;
    genesis_state.verify_pen_slug_binding(&pen_slug_binding)?;

    let mut dir_snap = rec.directory.clone().unwrap_or_default();
    if dir_snap.pen_name.is_empty() || dir_snap.pen_name == rec.pen_slug {
        dir_snap.pen_name = effective_pen_slug.clone();
    }
    dir_snap.pen_slug = effective_pen_slug.clone();
    dir_snap.pen_slug_binding = Some(pen_slug_binding.clone());
    if dir_snap.allowed_relay_urls.is_empty() && !rec.owner_signed_relay_urls.is_empty() {
        dir_snap.allowed_relay_urls = collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }
    ensure_owner_ek_on_directory(owner, &genesis_state, &mut dir_snap, rec.directory.as_ref())?;

    let has_admission_voucher = admission_voucher.is_some();
    let persist_reg = |store: &mut ClientStore,
                       relays_opt: Option<Vec<Url>>,
                       dir_seq_opt: Option<u64>,
                       slug: String,
                       reg: Url,
                       binding: PenSlugBinding,
                       voucher: Option<SignupAdmissionVoucher>,
                       dir: DirectorySnapshot|
     -> anyhow::Result<()> {
        store.mutate_pen_atomic(&rec.group_id, |u| {
            u.pen_slug = slug;
            u.registry_url = reg;
            if let Some(rl) = relays_opt {
                u.allowed_relay_urls = rl;
            }
            u.pen_slug_binding = Some(binding);
            u.admission_voucher = voucher;
            u.directory = Some(dir);
            if let Some(seq) = dir_seq_opt {
                u.directory_seq = seq;
            }
            Ok(())
        })?;
        Ok(())
    };
    if has_admission_voucher {
        persist_reg(
            store,
            None,
            None,
            effective_pen_slug.clone(),
            target_registry.clone(),
            pen_slug_binding.clone(),
            admission_voucher.clone(),
            dir_snap.clone(),
        )?;
    }

    let mut existing_meta = None;
    if !has_pending_genesis {
        match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
            Ok(Some(meta)) => existing_meta = Some(meta),
            Ok(None) => {}
            Err(err) if has_admission_voucher => bail!(
                "failed checking pen '{effective_pen_slug}' status on {target_registry}: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` without spending another claim code"
            ),
            Err(err) => return Err(err.into()),
        }
    }

    let (plan_tier, pinned_relay_url, allowed_relay_urls) = if let Some(meta) = existing_meta {
        (meta.plan_tier, meta.pinned_relay_url, meta.allowed_relay_urls)
    } else {
        match client
            .create_pen(&sk_owner, &genesis_entry, &[], admission_voucher.as_ref())
            .await
        {
            Ok(resp) => {
                let _ = store.clear_pending_op(&rec.group_id, 1);
                (resp.plan_tier, resp.pinned_relay_url, resp.allowed_relay_urls)
            }
            Err(RegistryClientError::HttpStatus { status: 409, code, message })
                if has_pending_genesis =>
            {
                match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                    Ok(Some(meta))
                        if meta.head_seq >= 1
                            && (meta.head_seq > 1 || meta.head_hash == rec.genesis_hash) =>
                    {
                        let _ = store.clear_pending_op(&rec.group_id, 1);
                        (meta.plan_tier, meta.pinned_relay_url, meta.allowed_relay_urls)
                    }
                    _ => return Err(RegistryClientError::HttpStatus { status: 409, code, message }.into()),
                }
            }
            Err(err) if has_admission_voucher && has_pending_genesis => bail!(
                "POST /v2/pens to {target_registry} failed: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` before the voucher expires without spending another claim code"
            ),
            Err(err) => {
                return Err(format_register_failure(
                    &effective_pen_slug,
                    err,
                    has_admission_voucher,
                    false,
                ));
            }
        }
    };

    let next_dir_seq = rec.directory_seq.saturating_add(1).max(1);
    let dir_cbor = SignedDirectorySnapshot::sign(
        &sk_owner,
        rec.group_id,
        genesis_state.owner_epoch(),
        genesis_state.gmk_epoch(),
        next_dir_seq,
        &gmk,
        &dir_snap,
    )?
    .to_canonical_cbor()?;
    if let Err(err) = client.put_directory(&rec.group_id, &sk_owner, &dir_cbor).await {
        if has_admission_voucher {
            bail!(
                "could not publish directory for pen '{effective_pen_slug}' to the registry: {err}\nPen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` without spending another claim code."
            );
        }
        return Err(err.into());
    }

    let effective_relays = if !rec.owner_signed_relay_urls.is_empty() {
        let mut pinned = rec.owner_signed_relay_urls.clone();
        apply_pinned_relay_hint(&mut pinned, &pinned_relay_url);
        pinned
    } else {
        let mut reg_relays = parse_and_validate_relays(&allowed_relay_urls, allow_insecure_http)?;
        if reg_relays.is_empty() {
            rec.allowed_relay_urls.clone()
        } else {
            apply_pinned_relay_hint(&mut reg_relays, &pinned_relay_url);
            reg_relays
        }
    };

    let voucher_tier = admission_voucher.as_ref().map(|v| v.tier.clone());
    persist_reg(
        store,
        Some(effective_relays.clone()),
        Some(next_dir_seq),
        effective_pen_slug.clone(),
        target_registry.clone(),
        pen_slug_binding,
        admission_voucher,
        dir_snap,
    )?;

    Ok(RegisterLocalPenOutcome {
        group_id: rec.group_id,
        genesis_hash: rec.genesis_hash,
        pen_slug: effective_pen_slug,
        plan_tier,
        voucher_tier,
        registry_url: target_registry,
        allowed_relay_urls: effective_relays.iter().map(canonical_relay_url_str).collect(),
        dir_seq: next_dir_seq,
        has_admission_voucher,
    })
}
