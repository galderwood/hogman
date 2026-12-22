//! Seal/open helpers for all three Unified PO Box lanes:
//! - Lane 1: Public Door drops (`seal_door_drop` / `open_door_drop`)
//! - Lane 2: Direct member mail & Owner-lane `DeviceAddRequest`
//! - Lane 3: `O(1)` `GMK`-encrypted `#pen` shouts (including owner-pinned notices)

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::types::{
    DOOR_DROP_PAD_BUCKET, DirectEnvelope, DoorOpenPayload, KnockPayload, MAX_DOOR_DROP_BYTES,
    MAX_POBOX_ENVELOPE_BYTES, MailBody, MailScope, OwnerEnvelope, POBOX_CLOCK_SKEW_SECS,
    POBOX_DIRECT_AAD_DOMAIN, POBOX_DOOR_DROP_AAD_DOMAIN, POBOX_ID_LEN, POBOX_OWNER_AAD_DOMAIN,
    POBOX_PAD_BUCKETS, POBOX_SHOUT_AAD_DOMAIN, POBOX_SHOUT_KDF_CONTEXT, POBOX_TTL_SECS,
    ShoutEnvelope, SignedMailPayload,
};
use crate::cbor::CanonicalCbor;
use crate::crypto::{
    AEAD_TAG_LEN, Ed25519PublicKey, Gmk, GroupId, HybridKemKeyPair, HybridKemPublicKey,
    HybridSealedBox, WrapAlg, compute_owner_ek_hash, open_hybrid_raw, pad_to_buckets, random_bytes,
    seal_hybrid_raw, unpad_from_buckets,
};
use crate::{DagError, ED25519_PK_LEN, GMK_LEN, GROUP_ID_LEN, Result, XCHACHA20_NONCE_LEN};

fn door_drop_aad(
    door_id: &[u8; POBOX_ID_LEN],
    group_id: &GroupId,
    wrap_alg: WrapAlg,
    door_secret: &[u8; POBOX_ID_LEN],
) -> Zeroizing<Vec<u8>> {
    let mut aad = Zeroizing::new(Vec::with_capacity(
        POBOX_DOOR_DROP_AAD_DOMAIN.len() + POBOX_ID_LEN + GROUP_ID_LEN + 2 + POBOX_ID_LEN,
    ));
    aad.extend_from_slice(POBOX_DOOR_DROP_AAD_DOMAIN);
    aad.extend_from_slice(door_id);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(door_secret);
    aad
}

fn direct_mail_aad(
    group_id: &GroupId,
    wrap_alg: WrapAlg,
    msg_id: &[u8; POBOX_ID_LEN],
    sender_device_pubkey: &Ed25519PublicKey,
    recipient_device_pubkey: &Ed25519PublicKey,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        POBOX_DIRECT_AAD_DOMAIN.len() + GROUP_ID_LEN + 2 + POBOX_ID_LEN + ED25519_PK_LEN * 2,
    );
    aad.extend_from_slice(POBOX_DIRECT_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(sender_device_pubkey.as_bytes());
    aad.extend_from_slice(recipient_device_pubkey.as_bytes());
    aad
}

fn owner_mail_aad(
    group_id: &GroupId,
    owner_epoch: u64,
    wrap_alg: WrapAlg,
    msg_id: &[u8; POBOX_ID_LEN],
    sender_device_pubkey: &Ed25519PublicKey,
    owner_ek_hash: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        POBOX_OWNER_AAD_DOMAIN.len() + GROUP_ID_LEN + 8 + 2 + POBOX_ID_LEN + ED25519_PK_LEN + 32,
    );
    aad.extend_from_slice(POBOX_OWNER_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&owner_epoch.to_be_bytes());
    aad.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(sender_device_pubkey.as_bytes());
    aad.extend_from_slice(owner_ek_hash);
    aad
}

fn shout_aad(
    group_id: &GroupId,
    gmk_epoch: u64,
    pinned: bool,
    msg_id: &[u8; POBOX_ID_LEN],
    sender_pubkey: &Ed25519PublicKey,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        POBOX_SHOUT_AAD_DOMAIN.len() + GROUP_ID_LEN + 8 + 1 + POBOX_ID_LEN + ED25519_PK_LEN,
    );
    aad.extend_from_slice(POBOX_SHOUT_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&gmk_epoch.to_be_bytes());
    aad.push(u8::from(pinned));
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(sender_pubkey.as_bytes());
    aad
}

fn verify_device_add_knock_freshness(
    payload: &SignedMailPayload,
    knock: &KnockPayload,
) -> Result<()> {
    if knock.sent_at_unix > payload.sent_at_unix.saturating_add(POBOX_CLOCK_SKEW_SECS) {
        return Err(DagError::InvalidInvite(
            "DeviceAddRequest knock sent_at_unix is ahead of outer payload".to_owned(),
        ));
    }
    let age = payload.sent_at_unix.saturating_sub(knock.sent_at_unix);
    if age > POBOX_TTL_SECS + POBOX_CLOCK_SKEW_SECS {
        return Err(DagError::InvalidInvite(
            "DeviceAddRequest knock sent_at_unix is stale relative to outer payload".to_owned(),
        ));
    }
    Ok(())
}

/// Seals a verified [`KnockPayload`] to `door.door_ek` in the `4096 B` bucket, binding the
/// registry-invisible `door_secret` into AAD, and enforces `MAX_DOOR_DROP_BYTES` (`8 KiB`).
pub fn seal_door_drop(
    door: &DoorOpenPayload,
    door_secret: &[u8; POBOX_ID_LEN],
    knock: &KnockPayload,
) -> Result<HybridSealedBox> {
    door.verify()?;
    knock.verify_for_door(door)?;

    let raw = Zeroizing::new(knock.to_canonical_cbor()?);
    let padded = Zeroizing::new(pad_to_buckets(&raw, &[DOOR_DROP_PAD_BUCKET])?);
    let aad = door_drop_aad(
        &door.door_id,
        &door.group_id,
        door.door_ek.wrap_alg,
        door_secret,
    );
    let sealed = seal_hybrid_raw(&door.door_ek, &door.group_id, &aad, &padded)?;

    let wire_len = sealed.to_canonical_cbor()?.len();
    if wire_len > MAX_DOOR_DROP_BYTES {
        return Err(DagError::Crypto(format!(
            "serialized door drop ({wire_len} bytes) exceeds MAX_DOOR_DROP_BYTES ({MAX_DOOR_DROP_BYTES})"
        )));
    }
    Ok(sealed)
}

/// Opens and strictly verifies a door drop against `door`, `door_secret`, and `door_kp`.
///
/// Validates `sealed` and exact `DOOR_DROP_PAD_BUCKET` ciphertext length BEFORE running
/// ML-KEM decapsulation / AEAD decryption.
pub fn open_door_drop(
    door: &DoorOpenPayload,
    door_secret: &[u8; POBOX_ID_LEN],
    door_kp: &HybridKemKeyPair,
    sealed: &HybridSealedBox,
) -> Result<KnockPayload> {
    door.verify()?;
    sealed.validate()?;
    let pt_len = sealed
        .ciphertext
        .len()
        .checked_sub(AEAD_TAG_LEN)
        .ok_or_else(|| DagError::Crypto("door drop ciphertext shorter than AEAD tag".to_owned()))?;
    if pt_len != DOOR_DROP_PAD_BUCKET {
        return Err(DagError::Crypto(format!(
            "door drop padded plaintext length {pt_len} must equal {DOOR_DROP_PAD_BUCKET}"
        )));
    }
    let aad = door_drop_aad(&door.door_id, &door.group_id, sealed.wrap_alg, door_secret);
    let padded = open_hybrid_raw(door_kp, &door.group_id, &aad, sealed)?;
    let raw = Zeroizing::new(unpad_from_buckets(&padded, &[DOOR_DROP_PAD_BUCKET])?);
    let knock = KnockPayload::from_canonical_cbor(&raw)?;
    knock.verify_for_door(door)?;
    Ok(knock)
}

/// Seals a verified direct `SignedMailPayload` to `recipient_ek` with 4 KiB bucket padding.
pub fn seal_direct_mail(
    recipient_ek: &HybridKemPublicKey,
    payload: &SignedMailPayload,
) -> Result<DirectEnvelope> {
    payload.verify()?;
    let MailScope::Direct {
        recipient_device_pubkey,
    } = payload.scope
    else {
        return Err(DagError::Unauthorized(
            "seal_direct_mail requires MailScope::Direct".to_owned(),
        ));
    };

    let raw = Zeroizing::new(payload.to_canonical_cbor()?);
    let padded = Zeroizing::new(pad_to_buckets(&raw, POBOX_PAD_BUCKETS)?);
    let aad = direct_mail_aad(
        &payload.group_id,
        recipient_ek.wrap_alg,
        &payload.msg_id,
        &payload.sender_pubkey,
        &recipient_device_pubkey,
    );
    let sealed = seal_hybrid_raw(recipient_ek, &payload.group_id, &aad, &padded)?;
    let env = DirectEnvelope {
        group_id: payload.group_id,
        msg_id: payload.msg_id,
        sender_device_pubkey: payload.sender_pubkey,
        recipient_device_pubkey,
        sealed,
    };
    env.validate()?;
    let wire_len = env.to_canonical_cbor()?.len();
    if wire_len > MAX_POBOX_ENVELOPE_BYTES {
        return Err(DagError::Crypto(format!(
            "DirectEnvelope ({wire_len} bytes) exceeds MAX_POBOX_ENVELOPE_BYTES ({MAX_POBOX_ENVELOPE_BYTES})"
        )));
    }
    Ok(env)
}

/// Opens a [`DirectEnvelope`] and strictly verifies structural bounds, bucket length,
/// outer/inner field bindings, signature, and freshness at `now_unix`.
pub fn open_direct_mail(
    recipient_kp: &HybridKemKeyPair,
    expected_group_id: &GroupId,
    expected_recipient_pubkey: &Ed25519PublicKey,
    env: &DirectEnvelope,
    now_unix: i64,
) -> Result<SignedMailPayload> {
    env.validate()?;
    if &env.group_id != expected_group_id {
        return Err(DagError::Unauthorized(
            "DirectEnvelope group_id mismatch".to_owned(),
        ));
    }
    if &env.recipient_device_pubkey != expected_recipient_pubkey {
        return Err(DagError::Unauthorized(
            "DirectEnvelope recipient_device_pubkey mismatch".to_owned(),
        ));
    }
    let aad = direct_mail_aad(
        &env.group_id,
        env.sealed.wrap_alg,
        &env.msg_id,
        &env.sender_device_pubkey,
        &env.recipient_device_pubkey,
    );
    let padded = open_hybrid_raw(recipient_kp, &env.group_id, &aad, &env.sealed)?;
    let raw = Zeroizing::new(unpad_from_buckets(&padded, POBOX_PAD_BUCKETS)?);
    let payload = SignedMailPayload::from_canonical_cbor(&raw)?;
    payload.verify()?;
    payload.verify_freshness(now_unix)?;

    if payload.group_id != env.group_id {
        return Err(DagError::Unauthorized(
            "DirectEnvelope inner/outer group_id mismatch".to_owned(),
        ));
    }
    if payload.msg_id != env.msg_id {
        return Err(DagError::Unauthorized(
            "DirectEnvelope inner/outer msg_id mismatch".to_owned(),
        ));
    }
    if payload.sender_pubkey != env.sender_device_pubkey {
        return Err(DagError::Unauthorized(
            "DirectEnvelope inner/outer sender_pubkey mismatch".to_owned(),
        ));
    }
    match payload.scope {
        MailScope::Direct {
            recipient_device_pubkey,
        } if recipient_device_pubkey == env.recipient_device_pubkey => Ok(payload),
        _ => Err(DagError::Unauthorized(
            "DirectEnvelope inner scope does not match recipient".to_owned(),
        )),
    }
}

/// Seals a verified owner-lane `SignedMailPayload` (`DeviceAddRequest`) to `owner_ek`,
/// verifying `compute_owner_ek_hash(owner_ek) == expected_owner_ek_hash` and knock freshness.
pub fn seal_owner_mail(
    owner_ek: &HybridKemPublicKey,
    expected_owner_ek_hash: &[u8; 32],
    payload: &SignedMailPayload,
) -> Result<OwnerEnvelope> {
    payload.verify()?;
    let MailScope::Owner { owner_epoch } = payload.scope else {
        return Err(DagError::Unauthorized(
            "seal_owner_mail requires MailScope::Owner".to_owned(),
        ));
    };
    let actual_hash = compute_owner_ek_hash(owner_ek)?;
    if &actual_hash != expected_owner_ek_hash {
        return Err(DagError::InvalidKey(
            "owner_ek hash does not match Layer-0 owner_ek_hash commitment".to_owned(),
        ));
    }
    if let MailBody::DeviceAddRequest(ref body) = payload.body {
        if body.knock_payload.opener_pubkey != payload.sender_pubkey {
            return Err(DagError::Unauthorized(
                "DeviceAddRequest knock opener_pubkey must match sender_pubkey".to_owned(),
            ));
        }
        if body.knock_payload.group_id != payload.group_id {
            return Err(DagError::Unauthorized(
                "DeviceAddRequest knock group_id must match payload.group_id".to_owned(),
            ));
        }
        verify_device_add_knock_freshness(payload, &body.knock_payload)?;
    }

    let raw = Zeroizing::new(payload.to_canonical_cbor()?);
    let padded = Zeroizing::new(pad_to_buckets(&raw, POBOX_PAD_BUCKETS)?);
    let aad = owner_mail_aad(
        &payload.group_id,
        owner_epoch,
        owner_ek.wrap_alg,
        &payload.msg_id,
        &payload.sender_pubkey,
        expected_owner_ek_hash,
    );
    let sealed = seal_hybrid_raw(owner_ek, &payload.group_id, &aad, &padded)?;
    let env = OwnerEnvelope {
        group_id: payload.group_id,
        owner_epoch,
        msg_id: payload.msg_id,
        sender_device_pubkey: payload.sender_pubkey,
        sealed,
    };
    env.validate()?;
    let wire_len = env.to_canonical_cbor()?.len();
    if wire_len > MAX_POBOX_ENVELOPE_BYTES {
        return Err(DagError::Crypto(format!(
            "OwnerEnvelope ({wire_len} bytes) exceeds MAX_POBOX_ENVELOPE_BYTES ({MAX_POBOX_ENVELOPE_BYTES})"
        )));
    }
    Ok(env)
}

/// Opens an [`OwnerEnvelope`] and strictly verifies structural bounds, bucket length,
/// outer/inner bindings, freshness at `now_unix`, and any embedded `KnockPayload`.
pub fn open_owner_mail(
    owner_kp: &HybridKemKeyPair,
    expected_group_id: &GroupId,
    expected_owner_epoch: u64,
    env: &OwnerEnvelope,
    now_unix: i64,
) -> Result<SignedMailPayload> {
    env.validate()?;
    if &env.group_id != expected_group_id {
        return Err(DagError::Unauthorized(
            "OwnerEnvelope group_id mismatch".to_owned(),
        ));
    }
    if env.owner_epoch != expected_owner_epoch {
        return Err(DagError::Unauthorized(
            "OwnerEnvelope owner_epoch mismatch".to_owned(),
        ));
    }
    let owner_ek = owner_kp.public_key()?;
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek)?;
    let aad = owner_mail_aad(
        &env.group_id,
        env.owner_epoch,
        env.sealed.wrap_alg,
        &env.msg_id,
        &env.sender_device_pubkey,
        &owner_ek_hash,
    );
    let padded = open_hybrid_raw(owner_kp, &env.group_id, &aad, &env.sealed)?;
    let raw = Zeroizing::new(unpad_from_buckets(&padded, POBOX_PAD_BUCKETS)?);
    let payload = SignedMailPayload::from_canonical_cbor(&raw)?;
    payload.verify()?;
    payload.verify_freshness(now_unix)?;

    if payload.group_id != env.group_id {
        return Err(DagError::Unauthorized(
            "OwnerEnvelope inner/outer group_id mismatch".to_owned(),
        ));
    }
    if payload.msg_id != env.msg_id {
        return Err(DagError::Unauthorized(
            "OwnerEnvelope inner/outer msg_id mismatch".to_owned(),
        ));
    }
    if payload.sender_pubkey != env.sender_device_pubkey {
        return Err(DagError::Unauthorized(
            "OwnerEnvelope inner/outer sender_pubkey mismatch".to_owned(),
        ));
    }
    match payload.scope {
        MailScope::Owner { owner_epoch } if owner_epoch == env.owner_epoch => {}
        _ => {
            return Err(DagError::Unauthorized(
                "OwnerEnvelope inner scope does not match owner_epoch".to_owned(),
            ));
        }
    }
    if let MailBody::DeviceAddRequest(ref body) = payload.body {
        if body.knock_payload.opener_pubkey != env.sender_device_pubkey {
            return Err(DagError::Unauthorized(
                "DeviceAddRequest knock opener_pubkey does not match outer sender".to_owned(),
            ));
        }
        if body.knock_payload.group_id != env.group_id {
            return Err(DagError::Unauthorized(
                "DeviceAddRequest knock group_id does not match envelope group_id".to_owned(),
            ));
        }
        verify_device_add_knock_freshness(&payload, &body.knock_payload)?;
        body.validate()?;
    }
    Ok(payload)
}

/// Derives the `O(1)` `#pen` shout encryption key:
/// `BLAKE3::derive_key("hogman-pobox-shout-v1", gmk || group_id || gmk_epoch_be)`.
pub fn derive_shout_key(gmk: &Gmk, group_id: &GroupId, gmk_epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(GMK_LEN + GROUP_ID_LEN + 8));
    input.extend_from_slice(gmk.as_bytes());
    input.extend_from_slice(group_id.as_bytes());
    input.extend_from_slice(&gmk_epoch.to_be_bytes());
    Zeroizing::new(blake3::derive_key(POBOX_SHOUT_KDF_CONTEXT, &input))
}

/// Encrypts a verified `MailScope::Shout` payload under `gmk` for `gmk_epoch` (`>= 1`)
/// with a mandatory 24-byte CSPRNG nonce and 4 KiB bucket padding.
pub fn seal_shout_mail(gmk: &Gmk, payload: &SignedMailPayload) -> Result<ShoutEnvelope> {
    payload.verify()?;
    let MailScope::Shout { gmk_epoch, pinned } = payload.scope else {
        return Err(DagError::Unauthorized(
            "seal_shout_mail requires MailScope::Shout".to_owned(),
        ));
    };
    if gmk_epoch == 0 {
        return Err(DagError::Crypto(
            "ShoutEnvelope gmk_epoch must be >= 1".to_owned(),
        ));
    }

    let raw = Zeroizing::new(payload.to_canonical_cbor()?);
    let padded = Zeroizing::new(pad_to_buckets(&raw, POBOX_PAD_BUCKETS)?);
    let key = derive_shout_key(gmk, &payload.group_id, gmk_epoch);
    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = shout_aad(
        &payload.group_id,
        gmk_epoch,
        pinned,
        &payload.msg_id,
        &payload.sender_pubkey,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 shout key init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 shout encryption failed".to_owned()))?;

    let env = ShoutEnvelope {
        group_id: payload.group_id,
        gmk_epoch,
        pinned,
        msg_id: payload.msg_id,
        sender_pubkey: payload.sender_pubkey,
        nonce,
        ciphertext,
    };
    env.validate()?;
    let wire_len = env.to_canonical_cbor()?.len();
    if wire_len > MAX_POBOX_ENVELOPE_BYTES {
        return Err(DagError::Crypto(format!(
            "ShoutEnvelope ({wire_len} bytes) exceeds MAX_POBOX_ENVELOPE_BYTES ({MAX_POBOX_ENVELOPE_BYTES})"
        )));
    }
    Ok(env)
}

/// Opens a [`ShoutEnvelope`] strictly for `(expected_group_id, expected_gmk_epoch)` and
/// verifies freshness at `now_unix`. Never trial-decrypts across keys or epochs.
pub fn open_shout_mail(
    gmk: &Gmk,
    expected_group_id: &GroupId,
    expected_gmk_epoch: u64,
    env: &ShoutEnvelope,
    now_unix: i64,
) -> Result<SignedMailPayload> {
    if expected_gmk_epoch == 0 {
        return Err(DagError::Crypto(
            "expected_gmk_epoch must be >= 1".to_owned(),
        ));
    }
    env.validate()?;
    if &env.group_id != expected_group_id {
        return Err(DagError::Unauthorized(
            "ShoutEnvelope group_id mismatch".to_owned(),
        ));
    }
    if env.gmk_epoch != expected_gmk_epoch {
        return Err(DagError::Unauthorized(
            "ShoutEnvelope gmk_epoch mismatch".to_owned(),
        ));
    }

    let key = derive_shout_key(gmk, &env.group_id, env.gmk_epoch);
    let aad = shout_aad(
        &env.group_id,
        env.gmk_epoch,
        env.pinned,
        &env.msg_id,
        &env.sender_pubkey,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| DagError::Crypto("XChaCha20-Poly1305 shout key init failed".to_owned()))?;
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(env.nonce),
                Payload {
                    msg: &env.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                DagError::Crypto("XChaCha20-Poly1305 shout decryption failed".to_owned())
            })?,
    );
    let raw = Zeroizing::new(unpad_from_buckets(&padded, POBOX_PAD_BUCKETS)?);
    let payload = SignedMailPayload::from_canonical_cbor(&raw)?;
    payload.verify()?;
    payload.verify_freshness(now_unix)?;

    if payload.group_id != env.group_id {
        return Err(DagError::Unauthorized(
            "ShoutEnvelope inner/outer group_id mismatch".to_owned(),
        ));
    }
    if payload.msg_id != env.msg_id {
        return Err(DagError::Unauthorized(
            "ShoutEnvelope inner/outer msg_id mismatch".to_owned(),
        ));
    }
    if payload.sender_pubkey != env.sender_pubkey {
        return Err(DagError::Unauthorized(
            "ShoutEnvelope inner/outer sender_pubkey mismatch".to_owned(),
        ));
    }
    match payload.scope {
        MailScope::Shout { gmk_epoch, pinned }
            if gmk_epoch == env.gmk_epoch && pinned == env.pinned =>
        {
            Ok(payload)
        }
        _ => Err(DagError::Unauthorized(
            "ShoutEnvelope inner scope does not match outer gmk_epoch/pinned".to_owned(),
        )),
    }
}
