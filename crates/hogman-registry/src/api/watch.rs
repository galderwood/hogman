//! Live Server-Sent Events (SSE) pen watch handler (`GET /v2/pens/{group_id}/watch`).

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{self, Stream};
use hogman_dag::{Ed25519PublicKey, GroupId};
use tokio::sync::broadcast::error::RecvError;

use super::auth::{record_request_nonce, validate_since_seq, verify_request_signature};
use super::handlers::error_response;
use super::rate_limit::SseConnectionGuard;
use super::{PublicApiState, SinceSeqQuery};
use crate::store::RegistryStore;
use crate::{RegistryError, decode_lower_hex_fixed};

struct SseWatchStreamState {
    store: Arc<RegistryStore>,
    group_id: GroupId,
    caller: Ed25519PublicKey,
    backlog_q: VecDeque<crate::store::WatchEvent>,
    rx: tokio::sync::broadcast::Receiver<crate::store::WatchEvent>,
    dir_rx: tokio::sync::watch::Receiver<Option<crate::store::DirectoryUpdateEvent>>,
    auth_rx: tokio::sync::watch::Receiver<u64>,
    _sse_guard: SseConnectionGuard,
    closing: bool,
}

pub(super) async fn handle_watch_sse(
    State(state): State<PublicApiState>,
    Path(group_id_hex): Path<String>,
    Query(query): Query<SinceSeqQuery>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let group_id = match decode_lower_hex_fixed::<32>(&group_id_hex, "group_id") {
        Ok(b) => GroupId(b),
        Err(err) => return error_response(err),
    };
    let since_seq = match validate_since_seq(query.since_seq) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    let auth = match verify_request_signature(&state, &headers, &Method::GET, &uri, &[]) {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let role = match state.store.inspect_caller_role(group_id, &auth.caller) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };
    if !role.can_read_pen() {
        return error_response(RegistryError::Forbidden(
            "caller is not authorized to watch this pen".to_owned(),
        ));
    }
    if let Err(err) = record_request_nonce(&state, &auth) {
        return error_response(err);
    }

    let sse_guard = match state.sse_tracker.try_acquire(group_id, auth.caller) {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let sub = match state.store.subscribe_watch_full(group_id, since_seq) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };

    let initial = SseWatchStreamState {
        store: state.store.clone(),
        group_id,
        caller: auth.caller,
        backlog_q: sub.backlog.into_iter().collect(),
        rx: sub.log_rx,
        dir_rx: sub.dir_rx,
        auth_rx: sub.auth_rx,
        _sse_guard: sse_guard,
        closing: false,
    };

    let live_stream = stream::unfold(initial, |mut st| async move {
        if st.closing {
            return None;
        }
        let is_still_authorized = |s: &SseWatchStreamState| {
            s.store
                .inspect_caller_role(s.group_id, &s.caller)
                .is_ok_and(|r| r.can_read_pen())
        };

        while let Some(ev) = st.backlog_q.pop_front() {
            if !is_still_authorized(&st) {
                return None;
            }
            if let Ok(data) = serde_json::to_string(&ev) {
                return Some((
                    Ok::<Event, Infallible>(Event::default().event("log_entry").data(data)),
                    st,
                ));
            }
        }

        loop {
            if !is_still_authorized(&st) {
                return None;
            }
            tokio::select! {
                biased;
                changed = st.auth_rx.changed() => {
                    if changed.is_err() || !is_still_authorized(&st) {
                        return None;
                    }
                }
                recv = st.rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if !is_still_authorized(&st) {
                                return None;
                            }
                            if let Ok(data) = serde_json::to_string(&ev) {
                                return Some((
                                    Ok::<Event, Infallible>(Event::default().event("log_entry").data(data)),
                                    st,
                                ));
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            if !is_still_authorized(&st) {
                                return None;
                            }
                            // NEVER silently drop missed entries (#4322 #4): emit an explicit
                            // `resync` event and immediately terminate the SSE stream so any
                            // subscriber reconnects and refetches via `GET /entries?since_seq=...`.
                            let data = serde_json::json!({
                                "missed": skipped,
                                "reason": "lagged",
                            })
                            .to_string();
                            st.closing = true;
                            return Some((
                                Ok::<Event, Infallible>(Event::default().event("resync").data(data)),
                                st,
                            ));
                        }
                        Err(RecvError::Closed) => return None,
                    }
                }
                dir_changed = st.dir_rx.changed() => {
                    match dir_changed {
                        Ok(()) => {
                            if !is_still_authorized(&st) {
                                return None;
                            }
                            let maybe_ev = st.dir_rx.borrow_and_update().clone();
                            if let Some(ev) = maybe_ev
                                && let Ok(data) = serde_json::to_string(&ev)
                            {
                                return Some((
                                    Ok::<Event, Infallible>(
                                        Event::default().event("directory_updated").data(data),
                                    ),
                                    st,
                                ));
                            }
                        }
                        Err(_) => return None,
                    }
                }
            }
        }
    });

    let boxed: std::pin::Pin<Box<dyn Stream<Item = std::result::Result<Event, Infallible>> + Send>> =
        Box::pin(live_stream);

    let sse = Sse::new(boxed).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    );
    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
