//! Unified PO Box wire types, door-key formatting, full-transcript SAS derivation,
//! and hybrid post-quantum / `GMK` seal-open primitives (Draft v5).

mod crypto;
mod types;
mod wake;

pub use crypto::{
    derive_shout_key, open_direct_mail, open_door_drop, open_owner_mail, open_shout_mail,
    seal_direct_mail, seal_door_drop, seal_owner_mail, seal_shout_mail,
};
pub use types::{
    DeviceAddBody, DirectEnvelope, DoorKind, DoorOpenPayload, DoorSecret, KnockPayload,
    MAX_AGENT_RESULT_BYTES, MAX_DOOR_DROP_BYTES, MAX_POBOX_ENVELOPE_BYTES, MAX_SECRET_DROP_BYTES,
    MAX_SEND_DECISION_BYTES, MAX_SEND_OFFER_BYTES, MAX_TEXT_MESSAGE_BYTES, MailBody, MailScope,
    OwnerEnvelope, POBOX_CLOCK_SKEW_SECS, POBOX_DEFAULT_MAX_DROPS, POBOX_DIRECT_AAD_DOMAIN,
    POBOX_DOOR_DROP_AAD_DOMAIN, POBOX_DOOR_DROP_ID_CONTEXT, POBOX_DOOR_KEY_PREFIX,
    POBOX_DOOR_OPEN_DOMAIN, POBOX_DOOR_SAS_DOMAIN, POBOX_ID_LEN, POBOX_KNOCK_DOMAIN,
    POBOX_MAIL_DOMAIN, POBOX_MAX_DROPS_LIMIT, POBOX_MAX_RELAY_URLS, POBOX_OWNER_AAD_DOMAIN,
    POBOX_PAD_BUCKETS, POBOX_SHOUT_AAD_DOMAIN, POBOX_SHOUT_KDF_CONTEXT, POBOX_SHOUT_PAD_BUCKETS,
    POBOX_TTL_SECS, POBOX_VERSION, ShoutEnvelope, SignedMailPayload, compute_door_drop_id,
    compute_door_sas, parse_door_key, verify_door_payload_bytes,
};
pub use wake::{
    MAX_WAKE_ACCEPT_BYTES, MAX_WAKE_AUTHORIZATION_BYTES, MAX_WAKE_CONFIG_BYTES,
    MAX_WAKE_CONFIG_TTL_SECS, MAX_WAKE_STATIC_BODY_BYTES, MAX_WAKE_STATIC_BODY_JSON_DEPTH,
    MAX_WAKE_TARGET_URL_BYTES, MIN_WAKE_STATIC_BODY_BYTES, POBOX_WAKE_CONFIG_DOMAIN,
    ParsedWakeUrl, SignedWakeConfig, WAKE_CONFIG_VERSION, WAKE_DEFAULT_MAX_PER_DAY,
    WAKE_DEFAULT_MIN_INTERVAL_SECS, WAKE_MAX_PER_DAY_MAX, WAKE_MAX_PER_DAY_MIN,
    WAKE_MIN_INTERVAL_MAX_SECS, WAKE_MIN_INTERVAL_MIN_SECS, WAKE_PATH_FP_CONTEXT, WakeAction,
    WakeUpsertConfig, compute_wake_path_fp, validate_json_nesting_depth, validate_wake_accept,
    validate_wake_authorization, validate_wake_static_body, validate_wake_target_url,
};
