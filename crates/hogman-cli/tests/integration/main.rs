#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../common/mod.rs"]
mod common;

mod cli_live_registry_e2e;
#[cfg(unix)]
mod compute_substrate_pr2_tests;
mod d100_pen_delete_leave_tests;
mod gate3_client_integration;
mod milestone1_live_daemon_e2e;
mod pr2_share_autorenew_ux_e2e;
mod pr3_service_browser_setup_e2e;
mod send_inbound_router_tests;
#[cfg(unix)]
mod step1_alpn_stream_tests;
#[cfg(unix)]
mod step2_developer_api_tests;
mod unified_daemon_hosting_tests;
mod v023_default_hosting_init_e2e;
mod v0_2_2_member_device_model_e2e;
