use std::sync::Arc;

use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::headers::{
    enforce_set_cookie_guard, harden_response_headers, hardened_text_response,
    strip_hop_by_hop_headers,
};
use super::server::{HttpProxyServer, PeerStreamPermit, PreparedBackend, ShareRoute};
use super::stream::{BoxedUpstreamIo, CancelOnDrop, CancellableIncomingBody};
use super::websocket::{
    compute_websocket_accept, extract_validated_websocket_key, validate_websocket_upgrade_response,
};
use crate::acl::SessionCancellationGuard;
use crate::folder::{HostdBody, empty_body};
use crate::ssrf::{
    IdentityScope, UpstreamPolicy, inject_trusted_forwarded_headers,
    resolve_and_dial_tcp_with_guard, sanitize_and_inject_identity_headers,
};
use crate::{HostdError, Result};

impl HttpProxyServer {
    pub(super) async fn proxy_to_upstream(
        self: &Arc<Self>,
        mut client_req: Request<Incoming>,
        route: Arc<ShareRoute>,
        session_guard: Arc<SessionCancellationGuard>,
        peer_permit: Arc<PeerStreamPermit>,
        share_permit: OwnedSemaphorePermit,
        bridge_done_guard: Arc<CancelOnDrop>,
    ) -> Response<HostdBody> {
        let cancel = session_guard.token();
        let ws_client_key = extract_validated_websocket_key(&client_req);
        let is_ws_upgrade = ws_client_key.is_some();

        // Extract path + query cleanly for upstream HTTP/1.1 request line.
        let path_and_query = client_req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        let upstream_host_hdr = match &route.backend {
            PreparedBackend::Http {
                upstream_host_header,
                ..
            }
            | PreparedBackend::Https {
                upstream_host_header,
                ..
            }
            | PreparedBackend::UnixSocket {
                upstream_host_header,
                ..
            } => upstream_host_header.clone(),
            PreparedBackend::StaticFolder(_) => unreachable!(),
        };

        // Prepare sanitized upstream headers:
        // - Unconditionally strip X-Hogman-*, X_Hogman_*, and untrusted proxy/auth headers first!
        // - Inject verified identity headers only if enabled for this share (including verified
        //   X-Hogman-Handle + X-Hogman-Member-Id when pushed by unified daemon on Phase-B pens).
        // - Inject trusted X-Forwarded-Proto: https + X-Forwarded-Host: <route.fqdn> when enabled.
        let mut upstream_headers = client_req.headers().clone();
        strip_hop_by_hop_headers(&mut upstream_headers, is_ws_upgrade);
        let peer_identity = self.acl.peer_identity(&session_guard.peer());
        sanitize_and_inject_identity_headers(
            &mut upstream_headers,
            &session_guard.peer(),
            IdentityScope::from(route.scope),
            &route.fqdn,
            &route.identity_headers,
            peer_identity.as_ref(),
        );
        if route.forwarded_headers {
            inject_trusted_forwarded_headers(&mut upstream_headers, &route.fqdn);
        }
        if let Ok(hv) = HeaderValue::from_str(&upstream_host_hdr) {
            upstream_headers.insert(header::HOST, hv);
        }

        // Dial validated local upstream (SSRF / DNS-rebinding checked inside resolve_and_dial_tcp,
        // or O_NOFOLLOW + SO_PEERCRED checked for unix://).
        let upstream_io = match self
            .dial_upstream_backend(&route.backend, &route.upstream_policy)
            .await
        {
            Ok(io) => io,
            Err(HostdError::Ssrf(msg)) => {
                warn!(%msg, "blocked SSRF upstream dial");
                debug!(share = %route.fqdn, %msg, "blocked SSRF upstream dial details");
                return hardened_text_response(
                    StatusCode::FORBIDDEN,
                    "upstream blocked by SSRF policy\n",
                );
            }
            Err(HostdError::Forbidden(msg)) => {
                warn!(%msg, "blocked upstream by peer cred / policy");
                debug!(share = %route.fqdn, %msg, "blocked upstream peer cred / policy details");
                return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream access denied\n");
            }
            Err(err) => {
                warn!(%err, "upstream dial failed");
                debug!(share = %route.fqdn, %err, "upstream dial failure details");
                return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream unavailable\n");
            }
        };

        let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(
            upstream_io,
        ))
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                warn!(%err, "upstream HTTP/1.1 handshake failed");
                debug!(share = %route.fqdn, %err, "upstream HTTP/1.1 handshake failure details");
                return hardened_text_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream handshake failed\n",
                );
            }
        };

        // Drive upstream HTTP/1.1 connection with upgrade support and wire its AbortHandle
        // directly to SessionCancellationGuard!
        let conn_task = tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        session_guard.attach_abort_handle(conn_task.abort_handle());

        if let Some(ws_client_key) = ws_client_key {
            // Capture client upgrade handle BEFORE sending empty body upstream.
            let client_upgrade = hyper::upgrade::on(&mut client_req);

            let mut up_req_builder = Request::builder()
                .method(client_req.method().clone())
                .uri(&path_and_query)
                .version(Version::HTTP_11);
            if let Some(h) = up_req_builder.headers_mut() {
                *h = upstream_headers;
            }
            let up_req = match up_req_builder.body(empty_body()) {
                Ok(r) => r,
                Err(_) => {
                    conn_task.abort();
                    return hardened_text_response(
                        StatusCode::BAD_REQUEST,
                        "invalid upgrade request\n",
                    );
                }
            };

            let ws_timeout = self.upstream_ws_upgrade_timeout;
            let up_resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    conn_task.abort();
                    return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
                }
                res = tokio::time::timeout(ws_timeout, sender.send_request(up_req)) => res,
            };

            let mut up_resp = match up_resp {
                Ok(Ok(r)) => r,
                Ok(Err(err)) => {
                    conn_task.abort();
                    warn!(%err, "upstream WebSocket upgrade request failed");
                    debug!(share = %route.fqdn, %err, "upstream WebSocket upgrade failure details");
                    return hardened_text_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream upgrade failed\n",
                    );
                }
                Err(_) => {
                    conn_task.abort();
                    warn!("upstream WebSocket upgrade request timed out");
                    debug!(share = %route.fqdn, "upstream WebSocket upgrade request timed out");
                    return hardened_text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream upgrade timed out\n",
                    );
                }
            };

            if up_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                let expected_accept = compute_websocket_accept(&ws_client_key);
                if !validate_websocket_upgrade_response(&up_resp, &expected_accept) {
                    conn_task.abort();
                    warn!("rejected invalid upstream 101 Switching Protocols response");
                    debug!(
                        share = %route.fqdn,
                        "rejected invalid upstream 101 Switching Protocols response for share"
                    );
                    return hardened_text_response(
                        StatusCode::BAD_GATEWAY,
                        "invalid upstream WebSocket upgrade response\n",
                    );
                }

                let mut resp_headers = up_resp.headers().clone();
                strip_hop_by_hop_headers(&mut resp_headers, true);
                if let Ok(accept_hv) = HeaderValue::from_str(&expected_accept) {
                    resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept_hv);
                }
                if let Err(msg) =
                    enforce_set_cookie_guard(&mut resp_headers, &route.fqdn, route.set_cookie_guard)
                {
                    conn_task.abort();
                    warn!(%msg, "rejected 101 Set-Cookie");
                    debug!(share = %route.fqdn, %msg, "rejected 101 Set-Cookie for share");
                    return hardened_text_response(
                        StatusCode::BAD_GATEWAY,
                        "blocked upstream cookie\n",
                    );
                }
                harden_response_headers(&mut resp_headers);

                let upstream_upgrade = hyper::upgrade::on(&mut up_resp);

                // CRITICAL: Transfer peer_permit, share_permit, session_guard, AND
                // bridge_done_guard into the spawned bidirectional wss:// task so concurrency
                // caps and live-kick cancellation stay active after serve_connection().with_upgrades()
                // returns — and normal WS close immediately drops bridge_done_guard so bridge_task
                // exits cleanly with zero leaked tasks!
                let ws_guard = Arc::clone(&session_guard);
                let ws_cancel = ws_guard.token();
                let ws_task = tokio::spawn(async move {
                    let _peer_permit = peer_permit;
                    let _share_permit = share_permit;
                    let _guard = ws_guard;
                    let _bridge_done_guard = bridge_done_guard;

                    let upgrades = tokio::select! {
                        biased;
                        _ = ws_cancel.cancelled() => {
                            conn_task.abort();
                            return;
                        }
                        res = tokio::time::timeout(ws_timeout, async {
                            let (c_res, u_res) = tokio::join!(client_upgrade, upstream_upgrade);
                            (c_res, u_res)
                        }) => match res {
                            Ok(pair) => pair,
                            Err(_) => {
                                warn!("WebSocket HTTP upgrade completion timed out");
                                conn_task.abort();
                                return;
                            }
                        },
                    };

                    let (Ok(c_up), Ok(u_up)) = upgrades else {
                        conn_task.abort();
                        return;
                    };

                    let mut client_io = TokioIo::new(c_up);
                    let mut upstream_io = TokioIo::new(u_up);

                    tokio::select! {
                        biased;
                        _ = ws_cancel.cancelled() => {
                            // Dropping client_io drops TlsStream<CancellableIrohBiStream>,
                            // immediately firing send.reset() + recv.stop(), and dropping
                            // upstream_io immediately closes the upstream TCP/Unix socket!
                            conn_task.abort();
                        }
                        _ = tokio::io::copy_bidirectional_with_sizes(&mut client_io, &mut upstream_io, 64 * 1024, 64 * 1024) => {
                            conn_task.abort();
                        }
                    }
                });
                session_guard.attach_abort_handle(ws_task.abort_handle());

                let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
                if let Some(h) = resp_builder.headers_mut() {
                    *h = resp_headers;
                }
                return resp_builder
                    .body(empty_body())
                    .expect("101 Switching Protocols build");
            }

            // Upstream declined 101 upgrade -> forward its regular HTTP response cleanly,
            // moving `share_permit` into the streaming body for its entire lifetime.
            return finalize_upstream_response(
                up_resp,
                &route,
                cancel,
                conn_task.abort_handle(),
                share_permit,
            );
        }

        // Standard (non-upgrade) HTTP request forwarding.
        let _peer_permit = peer_permit;
        let _bridge_done_guard = bridge_done_guard;
        let method = client_req.method().clone();
        let req_body = client_req
            .into_body()
            .map_err(|err| HostdError::Upstream(format!("client request body error: {err}")))
            .boxed();

        let mut up_req_builder = Request::builder()
            .method(method)
            .uri(&path_and_query)
            .version(Version::HTTP_11);
        if let Some(h) = up_req_builder.headers_mut() {
            *h = upstream_headers;
        }
        let up_req = match up_req_builder.body(req_body) {
            Ok(r) => r,
            Err(_) => {
                conn_task.abort();
                return hardened_text_response(
                    StatusCode::BAD_REQUEST,
                    "invalid upstream request\n",
                );
            }
        };

        let send_task = tokio::spawn(async move { sender.send_request(up_req).await });
        let send_abort = send_task.abort_handle();
        session_guard.attach_abort_handle(send_abort.clone());

        let response_header_timeout = self.upstream_response_header_timeout;
        let up_resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                send_abort.abort();
                conn_task.abort();
                return hardened_text_response(StatusCode::FORBIDDEN, "access revoked\n");
            }
            res = tokio::time::timeout(response_header_timeout, send_task) => match res {
                Ok(Ok(Ok(r))) => r,
                Ok(Ok(Err(err))) => {
                    conn_task.abort();
                    warn!(%err, "upstream request failed");
                    debug!(share = %route.fqdn, %err, "upstream request failure details");
                    return hardened_text_response(StatusCode::BAD_GATEWAY, "upstream error\n");
                }
                Ok(Err(_)) => {
                    conn_task.abort();
                    return hardened_text_response(StatusCode::FORBIDDEN, "request aborted\n");
                }
                Err(_) => {
                    send_abort.abort();
                    conn_task.abort();
                    warn!("upstream HTTP response headers timed out");
                    debug!(share = %route.fqdn, "upstream HTTP response headers timed out");
                    return hardened_text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream response timed out\n",
                    );
                }
            },
        };

        finalize_upstream_response(
            up_resp,
            &route,
            cancel,
            conn_task.abort_handle(),
            share_permit,
        )
    }

    async fn dial_upstream_backend(
        &self,
        backend: &PreparedBackend,
        upstream_policy: &UpstreamPolicy,
    ) -> Result<BoxedUpstreamIo> {
        match backend {
            PreparedBackend::Http {
                host,
                port,
                allow_loopback_target,
                ..
            } => {
                let (tcp, _addr) = resolve_and_dial_tcp_with_guard(
                    host,
                    *port,
                    upstream_policy,
                    self.config.upstream_dial_timeout,
                    &self.config.dial_guard,
                    *allow_loopback_target,
                )
                .await?;
                Ok(Box::new(tcp))
            }
            PreparedBackend::Https {
                host,
                port,
                server_name,
                tls_connector,
                allow_loopback_target,
                ..
            } => {
                let (tcp, _addr) = resolve_and_dial_tcp_with_guard(
                    host,
                    *port,
                    upstream_policy,
                    self.config.upstream_dial_timeout,
                    &self.config.dial_guard,
                    *allow_loopback_target,
                )
                .await?;
                let tls = tokio::time::timeout(
                    self.config.upstream_dial_timeout,
                    tls_connector.connect(server_name.clone(), tcp),
                )
                .await
                .map_err(|_| HostdError::Upstream("upstream TLS handshake timed out".to_owned()))?
                .map_err(|err| {
                    HostdError::Upstream(format!("upstream TLS handshake failed: {err}"))
                })?;
                Ok(Box::new(tls))
            }
            PreparedBackend::UnixSocket {
                path,
                access_mode,
                peer_cred_policy,
                ..
            } => {
                // Re-validate against live forbidden Unix prefixes right before dialing
                // (catches symlinks created after share registration).
                self.config.dial_guard.check_unix_socket_path(path)?;
                #[cfg(unix)]
                {
                    let unix = tokio::time::timeout(
                        self.config.upstream_dial_timeout,
                        crate::sidecar::connect_verified_unix_socket(
                            path,
                            *access_mode,
                            peer_cred_policy,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        HostdError::Upstream(format!(
                            "upstream Unix socket dial timed out for {}",
                            path.display()
                        ))
                    })??;
                    Ok(Box::new(unix))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, access_mode, peer_cred_policy);
                    Err(HostdError::Sidecar(
                        "unix:// upstreams are only supported on Unix".to_owned(),
                    ))
                }
            }
            PreparedBackend::StaticFolder(_) => unreachable!(),
        }
    }
}

fn finalize_upstream_response(
    up_resp: Response<Incoming>,
    route: &ShareRoute,
    cancel: CancellationToken,
    conn_abort: tokio::task::AbortHandle,
    share_permit: OwnedSemaphorePermit,
) -> Response<HostdBody> {
    let status = up_resp.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        conn_abort.abort();
        warn!("rejected unexpected 101 Switching Protocols on non-WebSocket request");
        debug!(
            share = %route.fqdn,
            "rejected unexpected 101 Switching Protocols for share"
        );
        return hardened_text_response(
            StatusCode::BAD_GATEWAY,
            "unexpected upstream protocol switch\n",
        );
    }
    let mut headers = up_resp.headers().clone();
    strip_hop_by_hop_headers(&mut headers, false);

    if let Err(msg) = enforce_set_cookie_guard(&mut headers, &route.fqdn, route.set_cookie_guard) {
        conn_abort.abort();
        warn!(%msg, "rejected upstream Set-Cookie");
        debug!(share = %route.fqdn, %msg, "rejected upstream Set-Cookie for share");
        return hardened_text_response(StatusCode::BAD_GATEWAY, "blocked upstream cookie\n");
    }
    harden_response_headers(&mut headers);

    let body = CancellableIncomingBody {
        inner: up_resp.into_body(),
        cancel,
        conn_abort,
        _share_permit: share_permit,
    }
    .boxed();

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    builder.body(body).expect("proxied response build")
}
