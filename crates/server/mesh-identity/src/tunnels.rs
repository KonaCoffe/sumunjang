//! SSE tunnel registry and approval routing, optionally across several instances.
//!
//! A tunnel is a live SSE connection, so it can only be served by the instance the Tray Agent is connected
//! to (`state.sse_tunnels`, `state.pending_tunnel_reqs` hold the local objects). With the Redis session
//! store every instance additionally:
//! - publishes tunnel metadata to Redis (`tun:<id>`, short TTL refreshed by a heartbeat) so any instance
//!   can find a tunnel, resolve its user and list all tunnels;
//! - routes events (`sso_request`, `force_logout`) and approval answers to the owning instance through
//!   a per-instance pub/sub channel (`node:<node_id>`), where `node_id` is this process's boot id.
//!
//! In memory mode all of this collapses to local lookups.

use super::*;
use futures_util::StreamExt as _;

const TUNNEL_META_TTL_SECS: u64 = 60;
const HEARTBEAT_SECS: u64 = 20;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct TunnelMeta {
    pub tunnel_id: String,
    pub user_sub: String,
    pub client_ip: String,
    /// Instance that owns the live connection
    pub node_id: String,
}

#[derive(Serialize, Deserialize)]
struct PendingMeta {
    user_sub: String,
    node_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum NodeMsg {
    Event {
        tunnel_id: String,
        event: String,
        data: String,
        remove: bool,
    },
    Approve {
        request_id: String,
        approved: bool,
    },
}

fn meta_of(state: &AppState, t: &ActiveSseTunnel) -> TunnelMeta {
    TunnelMeta {
        tunnel_id: t.tunnel_id.clone(),
        user_sub: t.user_sub.clone(),
        client_ip: t.client_ip.clone(),
        node_id: state.server_boot_id.clone(),
    }
}

/// Adds a live tunnel to this instance (and to the shared registry when running on Redis).
pub(crate) async fn register(state: &Arc<AppState>, tunnel: ActiveSseTunnel) {
    let meta = meta_of(state, &tunnel);
    state.sse_tunnels.insert(tunnel.tunnel_id.clone(), tunnel);
    if state.store.is_shared() {
        if let Err(e) = state.store.kv_put("tun", &meta.tunnel_id, &meta, TUNNEL_META_TTL_SECS).await {
            warn!("tunnel registry publish failed: {}", e);
        }
        // Keep the registry entry alive while the connection is open; it expires on its own if this node dies.
        let (st, id) = (Arc::clone(state), meta.tunnel_id.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(HEARTBEAT_SECS)).await;
                let alive = st.sse_tunnels.get(&id).map(|t| !t.tx.is_closed()).unwrap_or(false);
                if !alive {
                    break;
                }
                if let Some(t) = st.sse_tunnels.get(&id).map(|t| meta_of(&st, &t)) {
                    let _ = st.store.kv_put("tun", &id, &t, TUNNEL_META_TTL_SECS).await;
                }
            }
        });
    }
}

pub(crate) async fn unregister(state: &AppState, tunnel_id: &str) {
    state.sse_tunnels.remove(tunnel_id);
    if state.store.is_shared() {
        let _ = state.store.kv_del("tun", tunnel_id).await;
    }
}

/// Finds a tunnel anywhere in the cluster.
pub(crate) async fn find(state: &AppState, tunnel_id: &str) -> Option<TunnelMeta> {
    if let Some(t) = state.sse_tunnels.get(tunnel_id) {
        return Some(meta_of(state, &t));
    }
    if state.store.is_shared() {
        return state.store.kv_get::<TunnelMeta>("tun", tunnel_id).await.ok().flatten();
    }
    None
}

/// All live tunnels in the cluster (this instance only in memory mode).
pub(crate) async fn list_all(state: &AppState) -> Vec<TunnelMeta> {
    state.sse_tunnels.retain(|_, t| !t.tx.is_closed());
    let mut out: Vec<TunnelMeta> = state.sse_tunnels.iter().map(|e| meta_of(state, e.value())).collect();
    if state.store.is_shared() {
        match state.store.kv_list::<TunnelMeta>("tun").await {
            Ok(remote) => {
                for m in remote {
                    if !out.iter().any(|x| x.tunnel_id == m.tunnel_id) {
                        out.push(m);
                    }
                }
            }
            Err(e) => warn!("tunnel registry list failed: {}", e),
        }
    }
    out
}

fn deliver_local(state: &AppState, tunnel_id: &str, event: &str, data: &str, remove: bool) -> bool {
    let sent = state
        .sse_tunnels
        .get(tunnel_id)
        .map(|t| t.tx.send(Event::default().event(event.to_string()).data(data.to_string())).is_ok())
        .unwrap_or(false);
    if remove {
        state.sse_tunnels.remove(tunnel_id);
    }
    sent
}

/// Sends an SSE event to a tunnel (locally, or via the owning instance). `remove` also drops the tunnel
/// from the registry afterwards (force logout). Returns `false` when the tunnel is known to be gone;
/// for remote tunnels `true` means the event was handed to Redis.
pub(crate) async fn push_event(state: &AppState, meta: &TunnelMeta, event: &str, data: String, remove: bool) -> bool {
    if meta.node_id == state.server_boot_id || state.sse_tunnels.contains_key(&meta.tunnel_id) {
        let ok = deliver_local(state, &meta.tunnel_id, event, &data, remove);
        if remove {
            let _ = state.store.kv_del("tun", &meta.tunnel_id).await;
        }
        return ok;
    }
    if !state.store.is_shared() {
        return false;
    }
    let msg = NodeMsg::Event {
        tunnel_id: meta.tunnel_id.clone(),
        event: event.to_string(),
        data,
        remove,
    };
    match serde_json::to_string(&msg) {
        Ok(json) => state
            .store
            .publish(&state.store.node_channel(&meta.node_id), &json)
            .await
            .map_err(|e| warn!("tunnel event publish failed: {}", e))
            .is_ok(),
        Err(_) => false,
    }
}

/// Force-logs-out and drops every tunnel of `user_sub` (password reset, admin actions). Returns how many.
pub(crate) async fn close_user_tunnels(state: &AppState, user_sub: &str) -> usize {
    let mut closed = 0;
    for t in list_all(state).await {
        if t.user_sub == user_sub {
            let data = r#"{"reason":"비밀번호가 변경되어 연결이 종료되었습니다."}"#.to_string();
            if push_event(state, &t, "force_logout", data, true).await {
                closed += 1;
            }
        }
    }
    closed
}

// ---- pending approvals -------------------------------------------------------------------------

pub(crate) async fn register_pending(
    state: &AppState,
    request_id: &str,
    user_sub: &str,
    approve_tx: oneshot::Sender<bool>,
    ttl_secs: u64,
) {
    state.pending_tunnel_reqs.insert(
        request_id.to_string(),
        PendingTunnelAuth {
            user_sub: user_sub.to_string(),
            approve_tx,
        },
    );
    if state.store.is_shared() {
        let meta = PendingMeta {
            user_sub: user_sub.to_string(),
            node_id: state.server_boot_id.clone(),
        };
        if let Err(e) = state.store.kv_put("pend", request_id, &meta, ttl_secs + 5).await {
            warn!("pending approval publish failed: {}", e);
        }
    }
}

pub(crate) async fn cancel_pending(state: &AppState, request_id: &str) {
    state.pending_tunnel_reqs.remove(request_id);
    if state.store.is_shared() {
        let _ = state.store.kv_del("pend", request_id).await;
    }
}

/// Delivers the Tray Agent's answer to whichever instance is waiting for it.
/// `false` when no such request exists for `user_sub`.
pub(crate) async fn resolve_pending(state: &AppState, request_id: &str, user_sub: &str, approved: bool) -> bool {
    if let Some((_, pending)) = state.pending_tunnel_reqs.remove(request_id) {
        if pending.user_sub != user_sub {
            // Wrong user: put it back untouched so the real owner can still answer.
            state.pending_tunnel_reqs.insert(request_id.to_string(), pending);
            return false;
        }
        let _ = state.store.kv_del("pend", request_id).await;
        let _ = pending.approve_tx.send(approved);
        return true;
    }
    if !state.store.is_shared() {
        return false;
    }
    let Ok(Some(meta)) = state.store.kv_get::<PendingMeta>("pend", request_id).await else {
        return false;
    };
    if meta.user_sub != user_sub {
        return false;
    }
    // Only the caller that actually deletes the key may deliver (a request is answered once).
    if !state.store.kv_del("pend", request_id).await.unwrap_or(false) {
        return false;
    }
    let msg = NodeMsg::Approve {
        request_id: request_id.to_string(),
        approved,
    };
    match serde_json::to_string(&msg) {
        Ok(json) => state
            .store
            .publish(&state.store.node_channel(&meta.node_id), &json)
            .await
            .map_err(|e| warn!("approval publish failed: {}", e))
            .is_ok(),
        Err(_) => false,
    }
}

// ---- inbound messages for this instance --------------------------------------------------------

fn handle_node_msg(state: &AppState, raw: &str) {
    match serde_json::from_str::<NodeMsg>(raw) {
        Ok(NodeMsg::Event { tunnel_id, event, data, remove }) => {
            deliver_local(state, &tunnel_id, &event, &data, remove);
        }
        Ok(NodeMsg::Approve { request_id, approved }) => {
            if let Some((_, pending)) = state.pending_tunnel_reqs.remove(&request_id) {
                let _ = pending.approve_tx.send(approved);
            }
        }
        Err(e) => warn!("ignoring malformed node message: {}", e),
    }
}

/// Background task: listens on this instance's pub/sub channel and reconnects after failures.
pub(crate) async fn run_node_subscriber(state: Arc<AppState>) {
    let channel = state.store.node_channel(&state.server_boot_id);
    loop {
        if state.stopped.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        match state.store.subscribe(&channel).await {
            Ok(mut pubsub) => {
                info!("📡 Subscribed to node channel '{}'", channel);
                let mut stream = pubsub.on_message();
                loop {
                    if state.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    // a quiet channel must not keep a removed tenant's subscriber alive forever
                    match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
                        Err(_) => continue,
                        Ok(None) => break,
                        Ok(Some(msg)) => match msg.get_payload::<String>() {
                            Ok(payload) => handle_node_msg(&state, &payload),
                            Err(e) => warn!("bad pub/sub payload: {}", e),
                        },
                    }
                }
                warn!("node channel subscription ended; reconnecting");
            }
            Err(e) => warn!("node channel subscribe failed: {}", e),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_messages_roundtrip() {
        let msg = NodeMsg::Event {
            tunnel_id: "tun_1".into(),
            event: "force_logout".into(),
            data: "{\"reason\":\"x\"}".into(),
            remove: true,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"kind\":\"event\""));
        match serde_json::from_str::<NodeMsg>(&json).unwrap() {
            NodeMsg::Event { tunnel_id, remove, .. } => assert!(tunnel_id == "tun_1" && remove),
            _ => panic!("wrong variant"),
        }
        let approve = serde_json::to_string(&NodeMsg::Approve { request_id: "r".into(), approved: false }).unwrap();
        assert!(matches!(
            serde_json::from_str::<NodeMsg>(&approve).unwrap(),
            NodeMsg::Approve { approved: false, .. }
        ));
        assert!(serde_json::from_str::<NodeMsg>("{\"kind\":\"nope\"}").is_err());
    }
}
