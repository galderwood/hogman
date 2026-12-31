//! Acyclic Layer-1 local HTTPS ACME v2 + mock `ns1` test harness (`TestPki`, `MockNs1Server`,
//! `MockAcmeServer`, `MockAcmeStack`).
//!
//! Compiled strictly under `#[cfg(any(test, feature = "test-support"))]`; never included in
//! normal production `--bins --lib` builds.

pub mod http;
pub mod pki;
pub mod servers;

pub use http::{
    MockHttpReq, MockHttpResp, MockHttpsHandle, decode_jws_payload, read_http_request,
    spawn_https_server, write_http_response,
};
pub use pki::TestPki;
pub use servers::{
    AcmeOrderBehavior, MockAcmeServer, MockAcmeStack, MockAcmeState, MockNs1Server, MockNs1State,
};
