//! Seal/open helpers for all three Unified PO Box lanes:
//! - Lane 1: Public Door drops (`seal_door_drop` / `open_door_drop`)
//! - Lane 2: Direct member mail & Owner-lane `DeviceAddRequest`
//! - Lane 3: `O(1)` `GMK`-encrypted `#pen` shouts (including owner-pinned notices)

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::types::{
    DOOR_DROP_PAD_BUCKET, DirectEnvelope, DoorOpenPayload, DoorSecret, KnockPayload,
    MAX_DOOR_DROP_BYTES, MAX_POBOX_ENVELOPE_BYTES, MailBody, MailScope, OwnerEnvelope,
    POBOX_CLOCK_SKEW_SECS, POBOX_DIRECT_AAD_DOMAIN, POBOX_DOOR_DROP_AAD_DOMAIN, POBOX_ID_LEN,
    POBOX_OWNER_AAD_DOMAIN, POBOX_PAD_BUCKETS, POBOX_SHOUT_AAD_DOMAIN, POBOX_SHOUT_KDF_CONTEXT,
    POBOX_SHOUT_PAD_BUCKETS, POBOX_TTL_SECS, ShoutEnvelope, SignedMailPayload,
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
    door_secret: &DoorSecret,
) -> Zeroizing<Vec<u8>> {
    let mut aad = Zeroizing::new(Vec::with_capacity(
        POBOX_DOOR_DROP_AAD_DOMAIN.len() + POBOX_ID_LEN + GROUP_ID_LEN + 2 + POBOX_ID_LEN,
    ));
    aad.extend_from_slice(POBOX_DOOR_DROP_AAD_DOMAIN);
    aad.extend_from_slice(door_id);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(door_secret.as_bytes());
    aad
}

pub(super) fn direct_mail_aad(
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
///
/// Door expiry (`expires_at_unix`) is enforced by the registry and CLI via
/// `door.verify_active_at(now_unix)`, not inside this pure crypto function.
pub fn seal_door_drop(
    door: &DoorOpenPayload,
    door_secret: &DoorSecret,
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
///
/// Door expiry (`expires_at_unix`) is enforced by the registry and CLI via
/// `door.verify_active_at(now_unix)`, not inside this pure crypto function.
///
/// Error oracle note: pre-authentication failures (wrong `door_secret`, wrong `door_kp`,
/// tampered ciphertext/AAD) collapse to a single AEAD error, while post-AEAD validation
/// errors are distinct. Callers (registry / CLI) must map all failures to a uniform 404
/// or single user-facing error.
pub fn open_door_drop(
    door: &DoorOpenPayload,
    door_secret: &DoorSecret,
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
///
/// Error oracle note: pre-authentication failures collapse to a single AEAD error, while
/// post-AEAD validation errors are distinct. Callers (registry / CLI) must map all
/// failures to a uniform 404 or single user-facing error.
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
///
/// Error oracle note: pre-authentication failures collapse to a single AEAD error, while
/// post-AEAD validation errors are distinct. Callers (registry / CLI) must map all
/// failures to a uniform 404 or single user-facing error.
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
///
/// Known residuals:
/// - A departing member (`SelfRevokeDevice` / `hogman leave`) retains `shout_key` until the next
///   owner-signed `GMK` rotation.
/// - A newly admitted member can read the entire current `GMK` epoch's shout backlog.
/// - There is no forward secrecy (FS) or post-compromise security (PCS) within a `GMK` epoch.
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
    let padded = Zeroizing::new(pad_to_buckets(&raw, POBOX_SHOUT_PAD_BUCKETS)?);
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
///
/// Error oracle note: pre-authentication failures collapse to a single AEAD error, while
/// post-AEAD validation errors are distinct. Callers (registry / CLI) must map all
/// failures to a uniform 404 or single user-facing error.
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
    let raw = Zeroizing::new(unpad_from_buckets(&padded, POBOX_SHOUT_PAD_BUCKETS)?);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{
        CborMapBuilder, cbor_bytes, cbor_i64, cbor_u16, encode_canonical_value_int_keys,
    };
    use crate::crypto::{
        Ed25519SecretKey, Ed25519Signature, EntryHash, SigAlg, compute_owner_ek_hash,
        sign_device_pop,
    };
    use crate::pobox::types::{
        AppEnvelope, DeviceAddBody, DoorKind, MAX_SHOUT_ENVELOPE_BYTES, POBOX_APP_DM,
        POBOX_APP_SHOUT, POBOX_DEFAULT_MAX_DROPS, POBOX_MAIL_DOMAIN, POBOX_VERSION,
    };

    const NOW_UNIX: i64 = 1_760_000_000;

    fn make_door(
        group_id: GroupId,
        owner_sk: &Ed25519SecretKey,
        opener_sk: &Ed25519SecretKey,
        door_kind: DoorKind,
    ) -> (DoorOpenPayload, HybridKemKeyPair) {
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let mut door = DoorOpenPayload {
            version: POBOX_VERSION,
            door_id: [0x11; 16],
            group_id,
            genesis_hash: EntryHash([0x22; 32]),
            owner_epoch: 1,
            pk_owner: owner_sk.public_key(),
            genesis_pk_owner: None,
            owner_ek_hash: None,
            pen_slug: "homelab".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            relay_urls: vec!["https://relay.example/".to_owned()],
            door_kind,
            opener_pubkey: opener_sk.public_key(),
            door_ek: door_kp.public_key().unwrap(),
            opened_at_unix: NOW_UNIX,
            expires_at_unix: NOW_UNIX + 600,
            max_drops: POBOX_DEFAULT_MAX_DROPS,
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        door.sign(opener_sk).unwrap();
        (door, door_kp)
    }

    fn make_knock(
        door: &DoorOpenPayload,
        dev_sk: &Ed25519SecretKey,
        sent_at_unix: i64,
    ) -> KnockPayload {
        let dev_kp = HybridKemKeyPair::generate().unwrap();
        let ek_device = dev_kp.public_key().unwrap();
        let device_pop = sign_device_pop(dev_sk, &door.group_id, &ek_device).unwrap();
        let mut knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: door.door_id,
            group_id: door.group_id,
            opener_pubkey: door.opener_pubkey,
            pk_device: dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device,
            device_pop,
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            wants_host: false,
            sent_at_unix,
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        knock.sign(dev_sk).unwrap();
        knock
    }

    fn build_raw_signed_payload(
        group_id: GroupId,
        msg_id: [u8; POBOX_ID_LEN],
        sender_sk: &Ed25519SecretKey,
        scope_val: ciborium::Value,
        body_val: ciborium::Value,
    ) -> Vec<u8> {
        let mut unsigned_map = CborMapBuilder::new();
        unsigned_map
            .insert(1, cbor_u16(POBOX_VERSION))
            .insert(2, cbor_bytes(group_id.as_bytes().as_slice()))
            .insert(3, cbor_bytes(msg_id.as_slice()))
            .insert(4, cbor_i64(NOW_UNIX))
            .insert(5, cbor_bytes(sender_sk.public_key().as_bytes().as_slice()))
            .insert(6, scope_val.clone())
            .insert(7, body_val.clone());
        let unsigned_cbor = encode_canonical_value_int_keys(&unsigned_map.build()).unwrap();
        let mut sign_input = Vec::with_capacity(POBOX_MAIL_DOMAIN.len() + unsigned_cbor.len());
        sign_input.extend_from_slice(POBOX_MAIL_DOMAIN);
        sign_input.extend_from_slice(&unsigned_cbor);
        let sig = sender_sk.sign(&sign_input);

        let mut signed_map = CborMapBuilder::new();
        signed_map
            .insert(1, cbor_u16(POBOX_VERSION))
            .insert(2, cbor_bytes(group_id.as_bytes().as_slice()))
            .insert(3, cbor_bytes(msg_id.as_slice()))
            .insert(4, cbor_i64(NOW_UNIX))
            .insert(5, cbor_bytes(sender_sk.public_key().as_bytes().as_slice()))
            .insert(6, scope_val)
            .insert(7, body_val)
            .insert(8, cbor_bytes(sig.as_bytes().as_slice()));
        encode_canonical_value_int_keys(&signed_map.build()).unwrap()
    }

    fn seal_raw_direct(
        recipient_ek: &HybridKemPublicKey,
        group_id: GroupId,
        outer_msg_id: [u8; POBOX_ID_LEN],
        sender_pk: Ed25519PublicKey,
        recipient_pk: Ed25519PublicKey,
        padded: &[u8],
    ) -> DirectEnvelope {
        let aad = direct_mail_aad(
            &group_id,
            recipient_ek.wrap_alg,
            &outer_msg_id,
            &sender_pk,
            &recipient_pk,
        );
        let sealed = seal_hybrid_raw(recipient_ek, &group_id, &aad, padded).unwrap();
        DirectEnvelope {
            group_id,
            msg_id: outer_msg_id,
            sender_device_pubkey: sender_pk,
            recipient_device_pubkey: recipient_pk,
            sealed,
        }
    }

    fn seal_raw_owner(
        owner_ek: &HybridKemPublicKey,
        group_id: GroupId,
        owner_epoch: u64,
        outer_msg_id: [u8; POBOX_ID_LEN],
        sender_pk: Ed25519PublicKey,
        padded: &[u8],
    ) -> OwnerEnvelope {
        let owner_ek_hash = compute_owner_ek_hash(owner_ek).unwrap();
        let aad = owner_mail_aad(
            &group_id,
            owner_epoch,
            owner_ek.wrap_alg,
            &outer_msg_id,
            &sender_pk,
            &owner_ek_hash,
        );
        let sealed = seal_hybrid_raw(owner_ek, &group_id, &aad, padded).unwrap();
        OwnerEnvelope {
            group_id,
            owner_epoch,
            msg_id: outer_msg_id,
            sender_device_pubkey: sender_pk,
            sealed,
        }
    }

    fn seal_raw_shout(
        gmk: &Gmk,
        group_id: GroupId,
        gmk_epoch: u64,
        pinned: bool,
        outer_msg_id: [u8; POBOX_ID_LEN],
        sender_pk: Ed25519PublicKey,
        padded: &[u8],
    ) -> ShoutEnvelope {
        let key = derive_shout_key(gmk, &group_id, gmk_epoch);
        let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes().unwrap();
        let aad = shout_aad(&group_id, gmk_epoch, pinned, &outer_msg_id, &sender_pk);
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: padded,
                    aad: &aad,
                },
            )
            .unwrap();
        ShoutEnvelope {
            group_id,
            gmk_epoch,
            pinned,
            msg_id: outer_msg_id,
            sender_pubkey: sender_pk,
            nonce,
            ciphertext,
        }
    }

    #[test]
    fn inner_outer_msg_id_mismatch_rejected_after_valid_aead() {
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_kp = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kp.public_key().unwrap();
        let recip_sk = Ed25519SecretKey::generate().unwrap();
        let recip_kp = HybridKemKeyPair::generate().unwrap();
        let recip_ek = recip_kp.public_key().unwrap();
        let new_dev_sk = Ed25519SecretKey::generate().unwrap();
        let gmk = Gmk::generate().unwrap();
        let group_id = GroupId([0x31; 32]);
        let inner_id = [0xAA; POBOX_ID_LEN];
        let outer_id = [0xBB; POBOX_ID_LEN];

        // 1. DirectEnvelope inner/outer msg_id mismatch
        let mut direct_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: inner_id,
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: recip_sk.public_key(),
            },
            body: MailBody::Envelope(AppEnvelope::new(POBOX_APP_DM, b"hello".to_vec()).unwrap()),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        direct_payload.sign(&sender_sk).unwrap();
        let direct_padded = pad_to_buckets(
            &direct_payload.to_canonical_cbor().unwrap(),
            POBOX_PAD_BUCKETS,
        )
        .unwrap();
        let direct_env = seal_raw_direct(
            &recip_ek,
            group_id,
            outer_id,
            sender_sk.public_key(),
            recip_sk.public_key(),
            &direct_padded,
        );
        let err = open_direct_mail(
            &recip_kp,
            &group_id,
            &recip_sk.public_key(),
            &direct_env,
            NOW_UNIX,
        )
        .unwrap_err();
        assert!(
            matches!(err, DagError::Unauthorized(ref m) if m.contains("msg_id mismatch")),
            "unexpected err: {err}"
        );

        // 2. OwnerEnvelope inner/outer msg_id mismatch
        let (door, _) = make_door(group_id, &owner_sk, &sender_sk, DoorKind::AddOwnDevice);
        let knock = make_knock(&door, &new_dev_sk, NOW_UNIX);
        let mut owner_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: inner_id,
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: knock,
            })),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        owner_payload.sign(&sender_sk).unwrap();
        let owner_padded = pad_to_buckets(
            &owner_payload.to_canonical_cbor().unwrap(),
            POBOX_PAD_BUCKETS,
        )
        .unwrap();
        let owner_env = seal_raw_owner(
            &owner_ek,
            group_id,
            1,
            outer_id,
            sender_sk.public_key(),
            &owner_padded,
        );
        let err = open_owner_mail(&owner_kp, &group_id, 1, &owner_env, NOW_UNIX).unwrap_err();
        assert!(
            matches!(err, DagError::Unauthorized(ref m) if m.contains("msg_id mismatch")),
            "unexpected err: {err}"
        );

        // 3. ShoutEnvelope inner/outer msg_id mismatch
        let mut shout_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: inner_id,
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: 1,
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"announcement".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        shout_payload.sign(&sender_sk).unwrap();
        let shout_padded = pad_to_buckets(
            &shout_payload.to_canonical_cbor().unwrap(),
            POBOX_SHOUT_PAD_BUCKETS,
        )
        .unwrap();
        let shout_env = seal_raw_shout(
            &gmk,
            group_id,
            1,
            false,
            outer_id,
            sender_sk.public_key(),
            &shout_padded,
        );
        let err = open_shout_mail(&gmk, &group_id, 1, &shout_env, NOW_UNIX).unwrap_err();
        assert!(
            matches!(err, DagError::Unauthorized(ref m) if m.contains("msg_id mismatch")),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn owner_open_rejects_mismatched_knock_opener_pubkey() {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_kp = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kp.public_key().unwrap();
        let opener_sk = Ed25519SecretKey::generate().unwrap();
        let spoof_sender_sk = Ed25519SecretKey::generate().unwrap();
        let new_dev_sk = Ed25519SecretKey::generate().unwrap();
        let group_id = GroupId([0x32; 32]);

        let (door, _) = make_door(group_id, &owner_sk, &opener_sk, DoorKind::AddOwnDevice);
        let knock = make_knock(&door, &new_dev_sk, NOW_UNIX);
        let mut payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x44; POBOX_ID_LEN],
            sent_at_unix: NOW_UNIX,
            sender_pubkey: spoof_sender_sk.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
                knock_payload: knock,
            })),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        payload.sign(&spoof_sender_sk).unwrap();
        let padded =
            pad_to_buckets(&payload.to_canonical_cbor().unwrap(), POBOX_PAD_BUCKETS).unwrap();
        let env = seal_raw_owner(
            &owner_ek,
            group_id,
            1,
            payload.msg_id,
            spoof_sender_sk.public_key(),
            &padded,
        );
        let err = open_owner_mail(&owner_kp, &group_id, 1, &env, NOW_UNIX).unwrap_err();
        assert!(
            matches!(err, DagError::Unauthorized(ref m) if m.contains("opener_pubkey")),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn forbidden_scope_body_pairs_rejected_on_decode_and_open() {
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_kp = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kp.public_key().unwrap();
        let recip_sk = Ed25519SecretKey::generate().unwrap();
        let recip_kp = HybridKemKeyPair::generate().unwrap();
        let recip_ek = recip_kp.public_key().unwrap();
        let new_dev_sk = Ed25519SecretKey::generate().unwrap();
        let gmk = Gmk::generate().unwrap();
        let group_id = GroupId([0x33; 32]);
        let msg_id = [0x55; POBOX_ID_LEN];

        // 1. Direct + DeviceAddRequest
        let (door, _) = make_door(group_id, &owner_sk, &sender_sk, DoorKind::AddOwnDevice);
        let knock = make_knock(&door, &new_dev_sk, NOW_UNIX);
        let device_add_body = MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        }));
        let direct_scope = MailScope::Direct {
            recipient_device_pubkey: recip_sk.public_key(),
        };
        let raw_direct = build_raw_signed_payload(
            group_id,
            msg_id,
            &sender_sk,
            direct_scope.to_cbor_value().unwrap(),
            device_add_body.to_cbor_value().unwrap(),
        );
        assert!(SignedMailPayload::from_canonical_cbor(&raw_direct).is_err());
        let padded_direct = pad_to_buckets(&raw_direct, POBOX_PAD_BUCKETS).unwrap();
        let direct_env = seal_raw_direct(
            &recip_ek,
            group_id,
            msg_id,
            sender_sk.public_key(),
            recip_sk.public_key(),
            &padded_direct,
        );
        assert!(
            open_direct_mail(
                &recip_kp,
                &group_id,
                &recip_sk.public_key(),
                &direct_env,
                NOW_UNIX
            )
            .is_err()
        );

        // 2. Owner + Envelope
        let owner_scope = MailScope::Owner { owner_epoch: 1 };
        let env_body = MailBody::Envelope(
            AppEnvelope::new(POBOX_APP_DM, b"forbidden owner envelope".to_vec()).unwrap(),
        );
        let raw_owner = build_raw_signed_payload(
            group_id,
            msg_id,
            &sender_sk,
            owner_scope.to_cbor_value().unwrap(),
            env_body.to_cbor_value().unwrap(),
        );
        assert!(SignedMailPayload::from_canonical_cbor(&raw_owner).is_err());
        let padded_owner = pad_to_buckets(&raw_owner, POBOX_PAD_BUCKETS).unwrap();
        let owner_env = seal_raw_owner(
            &owner_ek,
            group_id,
            1,
            msg_id,
            sender_sk.public_key(),
            &padded_owner,
        );
        assert!(open_owner_mail(&owner_kp, &group_id, 1, &owner_env, NOW_UNIX).is_err());

        // 3. Shout + retired tag 2 (SecretDrop) and Shout + oversized (> 16 KiB) Envelope
        let shout_scope = MailScope::Shout {
            gmk_epoch: 1,
            pinned: false,
        };
        let mut secret_map = CborMapBuilder::new();
        secret_map
            .insert(0, cbor_u16(2))
            .insert(1, cbor_bytes(b"forbidden-secret".as_slice()));
        let raw_shout = build_raw_signed_payload(
            group_id,
            msg_id,
            &sender_sk,
            shout_scope.to_cbor_value().unwrap(),
            secret_map.build(),
        );
        assert!(SignedMailPayload::from_canonical_cbor(&raw_shout).is_err());
        let padded_shout = pad_to_buckets(&raw_shout, POBOX_SHOUT_PAD_BUCKETS).unwrap();
        let shout_env = seal_raw_shout(
            &gmk,
            group_id,
            1,
            false,
            msg_id,
            sender_sk.public_key(),
            &padded_shout,
        );
        assert!(open_shout_mail(&gmk, &group_id, 1, &shout_env, NOW_UNIX).is_err());

        let big_shout_body = MailBody::Envelope(
            AppEnvelope::new(POBOX_APP_SHOUT, vec![0x5a; MAX_SHOUT_ENVELOPE_BYTES + 1]).unwrap(),
        );
        let raw_big_shout = build_raw_signed_payload(
            group_id,
            msg_id,
            &sender_sk,
            shout_scope.to_cbor_value().unwrap(),
            big_shout_body.to_cbor_value().unwrap(),
        );
        assert!(SignedMailPayload::from_canonical_cbor(&raw_big_shout).is_err());
    }

    #[test]
    fn nonzero_padding_byte_rejected_after_valid_aead() {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let recip_sk = Ed25519SecretKey::generate().unwrap();
        let recip_kp = HybridKemKeyPair::generate().unwrap();
        let recip_ek = recip_kp.public_key().unwrap();
        let joiner_sk = Ed25519SecretKey::generate().unwrap();
        let gmk = Gmk::generate().unwrap();
        let group_id = GroupId([0x34; 32]);
        let msg_id = [0x66; POBOX_ID_LEN];

        // 1. DirectEnvelope
        let mut direct_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id,
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: recip_sk.public_key(),
            },
            body: MailBody::Envelope(AppEnvelope::new(POBOX_APP_DM, b"hi".to_vec()).unwrap()),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        direct_payload.sign(&sender_sk).unwrap();
        let mut direct_padded = pad_to_buckets(
            &direct_payload.to_canonical_cbor().unwrap(),
            POBOX_PAD_BUCKETS,
        )
        .unwrap();
        *direct_padded.last_mut().unwrap() = 0x01;
        let direct_env = seal_raw_direct(
            &recip_ek,
            group_id,
            msg_id,
            sender_sk.public_key(),
            recip_sk.public_key(),
            &direct_padded,
        );
        assert!(
            open_direct_mail(
                &recip_kp,
                &group_id,
                &recip_sk.public_key(),
                &direct_env,
                NOW_UNIX
            )
            .is_err()
        );

        // 2. Door drop
        let (door, door_kp) = make_door(group_id, &owner_sk, &owner_sk, DoorKind::JoinPen);
        let door_secret = DoorSecret::from_bytes([0x88; POBOX_ID_LEN]);
        let knock = make_knock(&door, &joiner_sk, NOW_UNIX);
        let mut knock_padded =
            pad_to_buckets(&knock.to_canonical_cbor().unwrap(), &[DOOR_DROP_PAD_BUCKET]).unwrap();
        *knock_padded.last_mut().unwrap() = 0x01;
        let door_aad = door_drop_aad(
            &door.door_id,
            &door.group_id,
            door.door_ek.wrap_alg,
            &door_secret,
        );
        let sealed_drop =
            seal_hybrid_raw(&door.door_ek, &door.group_id, &door_aad, &knock_padded).unwrap();
        assert!(open_door_drop(&door, &door_secret, &door_kp, &sealed_drop).is_err());

        // 3. ShoutEnvelope
        let mut shout_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id,
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: 1,
                pinned: false,
            },
            body: MailBody::Envelope(AppEnvelope::new(POBOX_APP_SHOUT, b"yo".to_vec()).unwrap()),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        shout_payload.sign(&sender_sk).unwrap();
        let mut shout_padded = pad_to_buckets(
            &shout_payload.to_canonical_cbor().unwrap(),
            POBOX_SHOUT_PAD_BUCKETS,
        )
        .unwrap();
        *shout_padded.last_mut().unwrap() = 0x01;
        let shout_env = seal_raw_shout(
            &gmk,
            group_id,
            1,
            false,
            msg_id,
            sender_sk.public_key(),
            &shout_padded,
        );
        assert!(open_shout_mail(&gmk, &group_id, 1, &shout_env, NOW_UNIX).is_err());
    }
}
