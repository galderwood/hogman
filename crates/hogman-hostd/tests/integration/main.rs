#![forbid(unsafe_code)]

pub(crate) mod common {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use hogman_acme::{AcmeProvider, CertMetadata, StoredCertificate};
    use hogman_dag::{AuthorityState, Ed25519PublicKey, Ed25519SecretKey, GroupId};
    use hogman_hostd::acl::AclController;
    use hogman_hostd::config::{HostdConfig, ShareConfig, UpstreamTarget};
    use hogman_hostd::http_proxy::ShareCertResolver;
    use hogman_hostd::ssrf::{DialGuard, UpstreamPolicy};
    use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
    use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
    use url::Url;

    pub(crate) fn test_pinned_acl(
        state: AuthorityState,
        host_pk: Ed25519PublicKey,
        host_sk: Option<Ed25519SecretKey>,
    ) -> Arc<AclController> {
        let genesis_hash = state.genesis_hash();
        let genesis_pk_owner = state.genesis_pk_owner();
        let min_owner_epoch = state.owner_epoch().max(1);
        AclController::with_pin(
            state,
            host_pk,
            host_sk,
            genesis_hash,
            genesis_pk_owner,
            min_owner_epoch,
        )
        .unwrap()
    }

    pub(crate) fn base_hostd_config(state: &AuthorityState, pen_apex: &str) -> HostdConfig {
        HostdConfig {
            group_id: state.group_id(),
            pen_slug: "mypen".to_owned(),
            pen_apex: pen_apex.to_owned(),
            pinned_genesis_hash: Some(state.genesis_hash()),
            pinned_pk_owner: Some(state.genesis_pk_owner()),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: false,
            bind_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            upstream_policy: UpstreamPolicy::default(),
            shares: Vec::new(),
            shares_file: None,
            cert_status_file: None,
            max_streams_per_peer: 16,
            max_requests_per_share: 16,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 10_000,
        }
    }

    pub(crate) fn web_share(fqdn: &str, url: &str) -> ShareConfig {
        ShareConfig {
            fqdn: fqdn.to_owned(),
            target: UpstreamTarget::Http {
                url: Url::parse(url).unwrap(),
            },
            direct_only: false,
        }
    }

    pub(crate) async fn bind_loopback_endpoint(
        group_id: GroupId,
        sk: &Ed25519SecretKey,
    ) -> Arc<ManagedPenEndpoint> {
        let mut cfg = PenEndpointConfig::new(*group_id.as_bytes(), *sk.as_bytes(), Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.https_probes = false;
        cfg.alpns = Vec::new();
        cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        cfg.bind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
        ManagedPenEndpoint::bind(cfg).await.unwrap()
    }

    pub(crate) async fn start_embedded_for_test(
        cfg: HostdConfig,
        host_sk: &Ed25519SecretKey,
        state: AuthorityState,
        cert_resolver: Arc<ShareCertResolver>,
    ) -> hogman_hostd::Result<(Arc<HostdServer>, Arc<ManagedPenEndpoint>)> {
        let mut ep_cfg = PenEndpointConfig::new(
            *cfg.group_id.as_bytes(),
            *host_sk.as_bytes(),
            cfg.allowed_relay_urls.clone(),
        );
        ep_cfg.allow_relay_disabled = cfg.allow_relay_disabled;
        ep_cfg.allow_insecure_http = cfg.allow_insecure_http;
        ep_cfg.bind_addrs = cfg.bind_addrs.clone();
        ep_cfg.ca_mode = CaRootMode::Embedded {
            extra_roots: Vec::new(),
        };
        let endpoint = ManagedPenEndpoint::bind(ep_cfg).await?;
        let dial_guard = DialGuard::new();
        for addr in endpoint
            .bound_sockets()
            .into_iter()
            .chain(cfg.bind_addrs.iter().copied())
            .chain(endpoint.local_addr().direct_addrs)
        {
            dial_guard.add_forbidden_port(addr.port());
        }
        let mut opts = EmbeddedHostdOptions::new(
            Arc::clone(&endpoint),
            Ed25519SecretKey::from_bytes(*host_sk.as_bytes()),
        );
        opts.dial_guard = dial_guard;
        match HostdServer::start_embedded(cfg, state, cert_resolver, opts).await {
            Ok(server) => Ok((server, endpoint)),
            Err(err) => {
                endpoint.shutdown().await;
                Err(err)
            }
        }
    }

    pub(crate) fn make_stored_cert(
        fqdn: &str,
        cert_pem: String,
        key_pem: String,
        now_unix: i64,
    ) -> StoredCertificate {
        StoredCertificate {
            cert_pem,
            key_pem,
            meta: CertMetadata {
                fqdn: fqdn.to_owned(),
                provider: AcmeProvider::LetsEncrypt,
                ca_directory_url: "https://acme.example/directory".to_owned(),
                account_id: "acct-1".to_owned(),
                ari_cert_id: None,
                issued_at_unix: now_unix - 60,
                not_before_unix: now_unix - 60,
                not_after_unix: now_unix + 86_400 * 60,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_explanation_url: None,
            },
        }
    }
}

mod acme_worker_tests;
mod gate3_hostd_tests;
mod shares_reload_tests;
mod stream_host_tests;
