#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../common/mod.rs"]
mod common;

#[cfg(unix)]
mod compute_substrate_pr2_tests;
mod hogman_send_e2e_tests;
mod milestone1_live_daemon_e2e;
mod pr2_share_autorenew_ux_e2e;
#[cfg(unix)]
mod step1_alpn_stream_tests;
#[cfg(unix)]
mod step2_developer_api_tests;
mod unified_daemon_hosting_tests;
