//! Unified PO Box wire types, door-key formatting, full-transcript SAS derivation,
//! and hybrid post-quantum / `GMK` seal-open primitives (Draft v5).

mod crypto;
mod types;

pub use crypto::{
    derive_shout_key, open_direct_mail, open_door_drop, open_owner_mail, open_shout_mail,
    seal_direct_mail, seal_door_drop, seal_owner_mail, seal_shout_mail,
};
pub use types::{
    AppEnvelope, DeviceAddBody, DirectEnvelope, DoorKind, DoorOpenPayload, DoorSecret,
    KnockPayload, MAX_APP_ENVELOPE_APP_LEN, MAX_DIRECT_ENVELOPE_BYTES, MAX_DOOR_DROP_BYTES,
    MAX_POBOX_ENVELOPE_BYTES, MAX_SHOUT_ENVELOPE_BYTES, MailBody, MailScope, OwnerEnvelope,
    POBOX_APP_DM, POBOX_APP_SHOUT, POBOX_CLOCK_SKEW_SECS, POBOX_DEFAULT_MAX_DROPS,
    POBOX_DIRECT_AAD_DOMAIN, POBOX_DOOR_DROP_AAD_DOMAIN, POBOX_DOOR_DROP_ID_CONTEXT,
    POBOX_DOOR_KEY_PREFIX, POBOX_DOOR_OPEN_DOMAIN, POBOX_DOOR_SAS_DOMAIN, POBOX_ID_LEN,
    POBOX_KNOCK_DOMAIN, POBOX_MAIL_DOMAIN, POBOX_MAX_DROPS_LIMIT, POBOX_MAX_RELAY_URLS,
    POBOX_OWNER_AAD_DOMAIN, POBOX_PAD_BUCKETS, POBOX_SHOUT_AAD_DOMAIN, POBOX_SHOUT_KDF_CONTEXT,
    POBOX_SHOUT_PAD_BUCKETS, POBOX_TTL_SECS, POBOX_VERSION, ShoutEnvelope, SignedMailPayload,
    compute_door_drop_id, compute_door_sas, parse_door_key, validate_app_namespace,
    verify_door_payload_bytes,
};
