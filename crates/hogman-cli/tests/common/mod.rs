pub use hogman_test_support::mock_registry;

use std::path::Path;

use hogman_cli::ops::{
    AUTO_SERVER_CERT_GRANT_TTL_DAYS, load_or_init_master_seed, load_owner_secret_key,
    load_verified_pen_gmk, store_device_hybrid_kem,
};
use hogman_cli::registry_client::RegistryClient;
use hogman_cli::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, open_device_keychains, PenClientRecord,
};
use hogman_dag::{
    AddDeviceOp, CanonicalCbor, Ed25519PublicKey, GrantId, HybridKemKeyPair, IssueCertGrantOp,
    LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry,
    WrapAlg, derive_pen_transport_key, sign_acme_root_grant, sign_device_pop, wrap_gmk,
};
use url::Url;

/// Computes the Phase-B `member_id` for a test directory insertion:
/// - Pre-Phase-B snapshots (`!dir.uses_phase_b_identity()`) keep `None`.
/// - Phase-B snapshots inherit the existing `member_id` when the normalized handle already exists
///   in `dir.members`, and otherwise mint a fresh unique non-zero 16-byte `member_id`.
#[allow(dead_code)]
pub fn member_id_for_test_directory(
    dir: &hogman_dag::DirectorySnapshot,
    handle: &str,
) -> Option<[u8; hogman_dag::MEMBER_ID_LEN]> {
    if !dir.uses_phase_b_identity() {
        return None;
    }
    let norm = hogman_dag::normalize_member_handle(handle).ok();
    if let Some(ref norm_h) = norm
        && let Some(existing_mid) = dir.members.values().find_map(|p| {
            (hogman_dag::normalize_member_handle(&p.handle).ok().as_deref() == Some(norm_h.as_str()))
                .then_some(p.member_id)
                .flatten()
        })
    {
        return Some(existing_mid);
    }
    Some(hogman_cli::ops::generate_unique_member_id(dir).expect("generate unique test member_id"))
}

/// Directly enrolls `member_dir` into `pen` owned by `owner_dir` via signed Layer-0 `AddDeviceOp`
/// (+ optional 90-day Root-Pen `IssueCertGrantOp` when `is_server == true`) and updates the
/// owner-signed encrypted directory + local pins. Returns `(approved_device_pubkey, optional_grant_id)`.
#[allow(dead_code, clippy::too_many_arguments)]
pub async fn enroll_direct_for_e2e(
    owner_dir: &Path,
    member_dir: &Path,
    pen: &str,
    reg_url: &str,
    handle: &str,
    device_name: &str,
    is_server: bool,
    no_auto_renew: bool,
) -> (Ed25519PublicKey, Option<GrantId>) {
    std::fs::create_dir_all(member_dir).expect("create member_dir");
    let mut owner_store = ClientStore::open(owner_dir.to_path_buf()).expect("open owner store");
    let owner_kc = open_device_keychains(owner_dir).expect("open owner keychain");
    let owner_rec = owner_store
        .find_by_slug(pen)
        .expect("find owner pen")
        .clone();
    let sk_owner = load_owner_secret_key(&owner_kc, owner_rec.group_id).expect("load sk_owner");
    let mut state = owner_store
        .load_pen_authority_log(&owner_rec.group_id)
        .expect("load owner log")
        .expect("owner log present");
    let gmk = load_verified_pen_gmk(&owner_kc, &state).expect("load gmk");

    let mem_kc = open_device_keychains(member_dir).expect("open member keychain");
    let mem_seed = load_or_init_master_seed(&mem_kc).expect("load member seed");
    let mem_sk = derive_pen_transport_key(&mem_seed, &owner_rec.group_id);
    let mem_pk = mem_sk.public_key();
    let mem_kem = HybridKemKeyPair::generate().expect("generate member kem");
    store_device_hybrid_kem(&mem_kc, owner_rec.group_id, &mem_kem).expect("store member kem");
    let mem_ek = mem_kem.public_key().expect("member ek");

    let reg = RegistryClient::new(Url::parse(reg_url).expect("parse reg url"), true)
        .expect("build registry client");
    let add = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: owner_rec.group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: mem_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: mem_ek.clone(),
            device_pop: sign_device_pop(&mem_sk, &owner_rec.group_id, &mem_ek).expect("device pop"),
            is_host: is_server,
            device_wrap: wrap_gmk(
                &gmk,
                &mem_ek,
                &owner_rec.group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &mem_pk,
            )
            .expect("wrap gmk"),
        })),
    }
    .sign(&sk_owner)
    .expect("sign add device");
    state.apply_entry(add.clone(), None).expect("apply add");
    reg.append_entry(&sk_owner, &owner_rec.group_id, &add, None, &[])
        .await
        .expect("append add device");

    let mut grant_id_opt = None;
    let mut auto_grant_opt = None;
    if is_server {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let grant_id = GrantId::generate().expect("grant id");
        let expires_at_unix =
            now_unix.saturating_add(AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400));
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
            &owner_rec.group_id,
            state.owner_epoch(),
            &grant_id,
            &mem_pk,
            expires_at_unix,
        );
        let grant = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: owner_rec.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: mem_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)
        .expect("sign grant");
        state.apply_entry(grant.clone(), None).expect("apply grant");
        reg.append_entry(&sk_owner, &owner_rec.group_id, &grant, None, &[])
            .await
            .expect("append grant");
        grant_id_opt = Some(grant_id);
        if !no_auto_renew {
            auto_grant_opt = Some(AutoRenewGrantRecord {
                grant_id,
                host_pubkey: mem_pk,
                scope: AutoRenewScope::RootPen,
                ttl_days: AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                last_renewed_at_unix: now_unix,
                expires_at_unix,
            });
        }
    }

    let mut dir = owner_rec.directory.clone().expect("owner directory");
    let member_id = member_id_for_test_directory(&dir, handle);
    dir.members.insert(
        mem_pk,
        MemberProfile {
            handle: handle.to_owned(),
            device_name: device_name.to_owned(),
            member_id,
        },
    );
    let dir_seq = owner_rec.directory_seq + 1;
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        owner_rec.group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        dir_seq,
        &gmk,
        &dir,
    )
    .expect("sign dir");
    reg.put_directory(
        &owner_rec.group_id,
        &sk_owner,
        &signed_dir.to_canonical_cbor().expect("dir cbor"),
    )
    .await
    .expect("put dir");

    owner_store
        .save_pen_authority_log(&state)
        .expect("save owner log");
    owner_store
        .mutate_pen_atomic(&owner_rec.group_id, |r| {
            r.record_verified_authority_head(&state);
            r.directory = Some(dir);
            r.directory_seq = dir_seq;
            if let Some(g) = auto_grant_opt.clone() {
                r.auto_renew_grants.push(g);
            }
            Ok(())
        })
        .expect("update owner pen");

    let mut mem_store = ClientStore::open(member_dir.to_path_buf()).expect("open member store");
    let mut mem_rec = PenClientRecord::new_joined_pin(
        owner_rec.group_id,
        owner_rec.genesis_hash,
        sk_owner.public_key(),
        mem_pk,
    );
    mem_rec.registry_url = Url::parse(reg_url).expect("parse reg url");
    mem_rec.pen_slug = pen.to_owned();
    mem_rec.pen_apex = owner_rec.pen_apex.clone();
    mem_store.upsert_pen(mem_rec).expect("upsert member pen");

    (mem_pk, grant_id_opt)
}
