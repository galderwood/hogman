//! Direct-only peer-to-peer file and folder transfer transport (`ALPN_SEND = b"hogman-send/1"`),
//! canonical RFC 8949 CBOR control framing, 48-byte binary chunk framing, and strict
//! cross-platform + APFS Unicode NFC / full Unicode case-folding path validation.

mod casefold_table;
pub mod path;
pub mod transport;
pub mod wire;

#[cfg(test)]
mod tests;

pub use path::{
    MAX_PATH_DEPTH, MAX_REL_PATH_BYTES, MAX_SEGMENT_BYTES, canonical_casefold_segment,
    validate_manifest_entries, validate_send_rel_path, validate_send_root_name,
    validate_send_segment,
};
pub use transport::{
    SEND_CLOSE_CODE_BARRIER_TIMEOUT, SEND_CLOSE_CODE_CANCELLED, SEND_CLOSE_CODE_DISABLED,
    SEND_CLOSE_CODE_HASH_MISMATCH, SEND_CLOSE_CODE_PROTOCOL_ERROR, SEND_CLOSE_CODE_RELAY_FALLBACK,
    SEND_CLOSE_CODE_REVOKED, SEND_CONN_RECEIVE_WINDOW_BYTES, SEND_CONN_SEND_WINDOW_BYTES,
    SEND_DIRECT_BARRIER_TIMEOUT, SEND_KEEP_ALIVE_INTERVAL, SEND_MAX_IDLE_TIMEOUT,
    SEND_SERVER_INITIAL_SEND_WINDOW_BYTES, SEND_STREAM_RECEIVE_WINDOW_BYTES, connect_send_direct,
    connect_send_direct_with_budget, enforce_send_direct_only, promote_send_receive_window,
    send_client_connect_options, send_client_transport_config, send_server_transport_config,
};
pub use wire::{
    AbortReason, CHUNK_HEADER_LEN, ChunkHeader, DeclineReason, DoneStatus, MAX_ABORT_BYTES,
    MAX_DECISION_BYTES, MAX_DONE_BYTES, MAX_FILES_PER_TRANSFER, MAX_MANIFEST_BYTES,
    MAX_OFFER_BYTES, MAX_RESUME_PLAN_BYTES, MAX_TOTAL_TRANSFER_BYTES, ManifestEntry, OfferDecision,
    ResumeCursor, ResumePlan, SEND_CHUNK_BYTES, SEND_RESUME_KEY_CONTEXT, SEND_WIRE_VERSION,
    TransferAbort, TransferDone, TransferKind, TransferManifest, TransferOffer,
    derive_send_resume_key, read_cbor_frame, read_cbor_frame_with_timeout,
    verified_prefix_len_bytes, write_cbor_frame,
};
