//! 개인 설정을 서버(`/api/v1/me/prefs/{kind}`)와 맞춘다: 개인 원격접속 연결, VPN 프로필, 라우팅 규칙.
//!
//! - 항목은 키로 구분한다(연결: 노드 id, VPN: `엔진:이름`, 규칙: 접두사). 서버 문서는 `{"items": {키: 값}}`.
//! - 세 갈래 합치기: 지난번 맞춘 상태(`base`, 이 기기 파일)와 이 기기(`local`), 서버(`remote`)를 견준다.
//!   한쪽만 바꿨으면 바꾼 쪽, 둘 다 바꿨으면 이 기기 쪽을 쓴다. 한쪽에서 지웠고 다른 쪽이 그대로면 지운다.
//! - 비밀은 올리지 않는다. VPN 프로필은 설정만 올리고, 다른 기기에서 처음 보는 FortiGate·AnyConnect·AXGate
//!   프로필은 비밀번호가 있어야 가져올 수 있어 "가져올 수 있는 프로필"로 남겨 둔다(Tailscale은 바로 만든다).
//!   표준 WireGuard는 설정에 비밀키가 들어 있어 맞추지 않는다.
//! - 동시 수정: 서버가 409를 주면 다시 읽어 합친다.

use crate::AppState;
use mesh_agent::ipc::Request;
use term_model::Node;
use mesh_proto::prefs::{PrefsDoc, PutPrefs, KIND_ROUTES, KIND_TERM_CONNECTIONS, KIND_VPN_PROFILES};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub type Items = BTreeMap<String, Value>;

pub const ALL_KINDS: &[&str] = &[KIND_TERM_CONNECTIONS, KIND_VPN_PROFILES, KIND_ROUTES];

/// 세 갈래 합치기.
pub fn merge3(base: &Items, local: &Items, remote: &Items) -> Items {
    let keys: BTreeSet<&String> = local.keys().chain(remote.keys()).collect();
    let mut out = Items::new();
    for k in keys {
        let (b, l, r) = (base.get(k), local.get(k), remote.get(k));
        let pick = match (l, r) {
            (Some(l), Some(r)) if l == r => Some(l),
            // 이 기기는 그대로, 서버가 바뀜 → 서버. 그 밖에는 이 기기.
            (Some(l), Some(r)) => Some(if b == Some(l) { r } else { l }),
            // 서버에 없다: 지난번에 있었고 이 기기가 그대로면 다른 기기가 지운 것.
            (Some(l), None) => (b != Some(l)).then_some(l),
            (None, Some(r)) => (b != Some(r)).then_some(r),
            (None, None) => None,
        };
        if let Some(v) = pick {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

// ---------- 원격접속 연결(트리) ----------

/// 개인 연결 트리를 항목으로 편다. 루트는 넣지 않는다(기기마다 같은 `root`). 값은 노드(자식 없이)와
/// `parent`(부모 id), `order`(부모 안의 순서).
pub fn flatten_tree(root: &Node) -> Items {
    fn walk(n: &Node, out: &mut Items) {
        for (i, c) in n.children.iter().enumerate() {
            let mut v = serde_json::to_value(Node { children: vec![], ..c.clone() }).unwrap_or(Value::Null);
            if let Value::Object(o) = &mut v {
                o.remove("children");
                o.insert("parent".into(), json!(n.id));
                o.insert("order".into(), json!(i));
            }
            out.insert(c.id.clone(), v);
            walk(c, out);
        }
    }
    let mut out = Items::new();
    walk(root, &mut out);
    out
}

/// 항목에서 트리를 다시 세운다. 부모가 없거나(지워진 폴더) 폴더가 아니거나 고리가 생기면 루트 아래에 둔다.
pub fn build_tree(root: &Node, items: &Items) -> Node {
    let mut nodes: BTreeMap<String, (Node, String, u64)> = BTreeMap::new();
    for (id, v) in items {
        let mut o = v.clone();
        let parent = o.get("parent").and_then(Value::as_str).unwrap_or("").to_string();
        let order = o.get("order").and_then(Value::as_u64).unwrap_or(u64::MAX);
        if let Value::Object(m) = &mut o {
            m.remove("parent");
            m.remove("order");
            m.insert("id".into(), json!(id));
        }
        match serde_json::from_value::<Node>(o) {
            Ok(n) if n.id != root.id => {
                nodes.insert(id.clone(), (n, parent, order));
            }
            _ => tracing::warn!(id, "맞출 수 없는 연결 항목을 건너뜁니다"),
        }
    }
    // 부모 확인: 폴더여야 하고, 따라 올라가 루트에 닿아야 한다.
    let is_folder = |id: &str, nodes: &BTreeMap<String, (Node, String, u64)>| {
        nodes.get(id).is_some_and(|(n, _, _)| n.kind == term_model::Kind::Folder)
    };
    let ids: Vec<String> = nodes.keys().cloned().collect();
    let mut parent_of: BTreeMap<String, String> = BTreeMap::new();
    for id in &ids {
        let p = nodes[id].1.clone();
        let ok = p == root.id || is_folder(&p, &nodes);
        parent_of.insert(id.clone(), if ok { p } else { root.id.clone() });
    }
    for id in &ids {
        let mut seen = BTreeSet::new();
        let mut cur = id.clone();
        while cur != root.id {
            if !seen.insert(cur.clone()) {
                parent_of.insert(id.clone(), root.id.clone());
                break;
            }
            cur = parent_of.get(&cur).cloned().unwrap_or_else(|| root.id.clone());
        }
    }
    let mut children: BTreeMap<String, Vec<(u64, String)>> = BTreeMap::new();
    for id in &ids {
        children.entry(parent_of[id].clone()).or_default().push((nodes[id].2, id.clone()));
    }
    fn attach(n: &mut Node, children: &BTreeMap<String, Vec<(u64, String)>>, nodes: &mut BTreeMap<String, (Node, String, u64)>) {
        let mut list = children.get(&n.id).cloned().unwrap_or_default();
        list.sort();
        for (_, id) in list {
            if let Some((mut c, _, _)) = nodes.remove(&id) {
                attach(&mut c, children, nodes);
                n.children.push(c);
            }
        }
    }
    let mut out = Node { children: vec![], ..root.clone() };
    attach(&mut out, &children, &mut nodes);
    out
}

// ---------- VPN 프로필 ----------

/// 맞추는 엔진과 목록 요청.
const VPN_ENGINES: &[&str] = &["forti", "ac", "axgate", "ts"];

fn list_request(engine: &str) -> Value {
    match engine {
        "forti" => json!({"cmd": "forti_list"}),
        "ac" => json!({"cmd": "ac_list"}),
        "axgate" => json!({"cmd": "axgate", "op": "list"}),
        _ => json!({"cmd": "tailscale", "op": "list"}),
    }
}

/// 목록의 프로필 → 맞출 값(`{engine, name, settings}`). 기기마다 다른 값(순서, 비밀 유무, 자동 연결,
/// Tailscale 기기 이름)은 뺀다.
pub fn vpn_value(engine: &str, profile: &Value) -> Option<(String, Value)> {
    let name = profile.get("name")?.as_str()?.to_string();
    let mut settings = profile.as_object()?.clone();
    for k in ["name", "priority", "has_password", "auto_connect", "warnings"] {
        settings.remove(k);
    }
    if engine == "ts" {
        settings.remove("hostname");
    }
    Some((format!("{engine}:{name}"), json!({"engine": engine, "name": name, "settings": settings})))
}

/// 이 기기의 VPN 프로필 하나(`엔진:이름`)를 가져오기 요청에 쓸 모양으로. 맞추기 값과 달리 자동 연결은 남긴다
/// (비밀만 다시 넣을 때 설정이 바뀌지 않게). Tailscale은 비밀이 없어 대상이 아니다.
pub async fn local_vpn_item(state: &AppState, key: &str) -> Result<Option<Value>, String> {
    let Some((engine, name)) = key.split_once(':') else { return Ok(None) };
    if !VPN_ENGINES.contains(&engine) || engine == "ts" {
        return Ok(None);
    }
    let req: Request = serde_json::from_value(list_request(engine)).map_err(|e| e.to_string())?;
    let list = state.agent.call(req).await.map_err(|e| e.to_string())?;
    Ok(list["items"].as_array().into_iter().flatten().find_map(|it| {
        let p = &it["profile"];
        (p["name"].as_str() == Some(name)).then(|| secret_item(engine, p)).flatten()
    }))
}

fn secret_item(engine: &str, profile: &Value) -> Option<Value> {
    let name = profile.get("name")?.as_str()?.to_string();
    let mut settings = profile.as_object()?.clone();
    for k in ["name", "priority", "has_password", "warnings"] {
        settings.remove(k);
    }
    Some(json!({"engine": engine, "name": name, "settings": settings}))
}

/// 이 기기의 VPN 프로필(항목, 연결 중인 키, Tailscale 기기 이름).
struct LocalVpn {
    items: Items,
    connected: BTreeSet<String>,
    ts_hostnames: BTreeMap<String, String>,
}

async fn local_vpn(state: &AppState) -> Result<LocalVpn, String> {
    let mut out = LocalVpn { items: Items::new(), connected: BTreeSet::new(), ts_hostnames: BTreeMap::new() };
    for engine in VPN_ENGINES {
        let req: Request = serde_json::from_value(list_request(engine)).map_err(|e| e.to_string())?;
        let list = state.agent.call(req).await.map_err(|e| e.to_string())?;
        for it in list["items"].as_array().cloned().unwrap_or_default() {
            let Some((key, v)) = vpn_value(engine, &it["profile"]) else { continue };
            if it["connected"].as_bool() == Some(true) {
                out.connected.insert(key.clone());
            }
            if *engine == "ts" {
                if let Some(h) = it["profile"]["hostname"].as_str() {
                    out.ts_hostnames.insert(v["name"].as_str().unwrap_or("").to_string(), h.to_string());
                }
            }
            out.items.insert(key, v);
        }
    }
    Ok(out)
}

/// 가져오기 때 받는 비밀(저장은 agent가 OS 비밀 저장소에).
#[derive(Debug, Default, Clone, Deserialize)]
pub struct VpnSecrets {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub vpn_key: Option<String>,
    #[serde(default)]
    pub tunnel_key: Option<String>,
}

/// 맞출 값 → agent 가져오기 요청. 비밀이 없으면 저장된 비밀을 그대로 쓴다(이미 있는 프로필을 바꿀 때).
pub fn vpn_import_request(item: &Value, secrets: &VpnSecrets, ts_hostname: Option<&str>) -> Option<Value> {
    let engine = item["engine"].as_str()?;
    let name = item["name"].as_str()?;
    let settings = item["settings"].clone();
    let nz = |s: &Option<String>| s.clone().filter(|s| !s.is_empty());
    Some(match engine {
        "forti" => {
            let mut r = json!({"cmd": "forti_import", "name": name, "settings": settings});
            if let Some(p) = nz(&secrets.password) {
                r["password"] = json!(p);
            }
            r
        }
        "ac" => {
            let mut profile = settings;
            if let Some(p) = nz(&secrets.password) {
                profile["password"] = json!(p);
            }
            json!({"cmd": "ac_import", "name": name, "profile": profile})
        }
        "axgate" => {
            let mut profile = settings;
            profile["name"] = json!(name);
            let mut s = serde_json::Map::new();
            for (k, v) in [("password", &secrets.password), ("vpn_key", &secrets.vpn_key), ("tunnel_key", &secrets.tunnel_key)] {
                if let Some(v) = nz(v) {
                    s.insert(k.into(), json!(v));
                }
            }
            json!({"cmd": "axgate", "op": "import", "name": name, "profile": profile, "secrets": s})
        }
        "ts" => {
            let mut r = json!({"cmd": "tailscale", "op": "add", "name": name});
            for k in ["control_url", "accept_routes"] {
                if let Some(v) = settings.get(k).filter(|v| !v.is_null()) {
                    r[k] = v.clone();
                }
            }
            if let Some(h) = ts_hostname {
                r["hostname"] = json!(h);
            }
            r
        }
        _ => return None,
    })
}

fn vpn_remove_request(item: &Value) -> Option<Value> {
    let name = item["name"].as_str()?;
    Some(match item["engine"].as_str()? {
        "forti" => json!({"cmd": "forti_remove", "name": name}),
        "ac" => json!({"cmd": "ac_remove", "name": name}),
        "axgate" => json!({"cmd": "axgate", "op": "remove", "name": name}),
        "ts" => json!({"cmd": "tailscale", "op": "remove", "name": name}),
        _ => return None,
    })
}

/// 가져오려면 비밀이 필요한 엔진(Tailscale은 브라우저 로그인이라 필요 없다).
fn needs_secret(item: &Value) -> bool {
    item["engine"].as_str() != Some("ts")
}

async fn agent_call(state: &AppState, req: Value) -> Result<Value, String> {
    let req: Request = serde_json::from_value(req).map_err(|e| e.to_string())?;
    state.agent.call(req).await.map_err(|e| e.to_string())
}

// ---------- 라우팅 규칙 ----------

async fn local_routes(state: &AppState) -> Result<Items, String> {
    let list = agent_call(state, json!({"cmd": "user_routes", "op": "list"})).await?;
    Ok(list["items"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let prefix = r["prefix"].as_str()?.to_string();
            Some((prefix.clone(), json!({"prefix": prefix, "via": r["via"]})))
        })
        .collect())
}

// ---------- 이 기기의 기록 ----------

/// 종류마다 지난번 맞춘 상태와 마지막으로 본 서버 항목(가져올 수 있는 VPN 프로필을 보이는 데 쓴다).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct KindState {
    #[serde(default)]
    base: Items,
    #[serde(default)]
    remote: Items,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct SyncFile {
    #[serde(default)]
    kinds: BTreeMap<String, KindState>,
}

fn sync_path(dir: &Path, account: &str) -> PathBuf {
    dir.join(format!("prefs-sync-{account}.json"))
}

fn load_file(path: &Path) -> SyncFile {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_file(path: &Path, f: &SyncFile) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(f).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

// ---------- 서버 ----------

struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
}

fn items_of(doc: &PrefsDoc) -> Items {
    doc.data.get("items").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

impl Client {
    fn url(&self, kind: &str) -> String {
        format!("{}{}/{kind}", self.base.trim_end_matches('/'), mesh_proto::paths::ME_PREFS)
    }

    async fn get(&self, kind: &str) -> Result<PrefsDoc, String> {
        let r = self.http.get(self.url(kind)).bearer_auth(&self.token).send().await.map_err(|e| format!("서버에 닿지 못했습니다: {e}"))?;
        match r.status().as_u16() {
            200 => r.json().await.map_err(|e| format!("서버 응답 형식 오류: {e}")),
            404 => Err("서버가 개인 설정 저장을 아직 지원하지 않습니다".into()),
            401 | 403 => Err("개인 설정을 읽을 권한이 없습니다".into()),
            s => Err(format!("개인 설정을 읽지 못했습니다(HTTP {s})")),
        }
    }

    /// 바꿨으면 `Ok(Some)`, 그 사이 다른 기기가 바꿨으면 `Ok(None)`.
    async fn put(&self, kind: &str, base_revision: u64, items: &Items) -> Result<Option<PrefsDoc>, String> {
        let body = PutPrefs { base_revision, data: json!({ "items": items }) };
        let r = self.http.put(self.url(kind)).bearer_auth(&self.token).json(&body).send().await.map_err(|e| format!("서버에 닿지 못했습니다: {e}"))?;
        match r.status().as_u16() {
            200 => r.json().await.map(Some).map_err(|e| format!("서버 응답 형식 오류: {e}")),
            409 => Ok(None),
            s => {
                let msg = r.json::<Value>().await.ok().and_then(|v| v["message"].as_str().map(str::to_string)).unwrap_or_default();
                Err(format!("개인 설정을 저장하지 못했습니다(HTTP {s}) {msg}").trim().to_string())
            }
        }
    }
}

// ---------- 맞추기 ----------

/// 맞춘 결과.
#[derive(Debug, Default, Clone, Serialize)]
pub struct SyncReport {
    /// 종류별 오류(성공한 종류는 없다).
    pub errors: BTreeMap<String, String>,
    /// 이 기기에서 바뀐 종류(화면이 다시 읽는다).
    pub changed: Vec<String>,
    /// 다른 기기에서 쓰는데 이 기기에는 없는 VPN 프로필(비밀번호가 있어야 가져온다).
    pub pending_vpn: Vec<Value>,
}

/// 한 종류 맞추기 중 바꿀 것: 서버에서 뺄 키(가져올 수 있는 VPN 프로필을 "안 가져오기"로 치울 때).
#[derive(Default)]
pub struct Tweaks {
    pub drop_keys: Vec<String>,
}

/// 로그인한 계정으로 고른 종류를 맞춘다. 같은 때 둘이 돌지 않게 `state.sync_lock`을 잡는다.
pub async fn sync(state: &AppState, token: String, kinds: &[&str], tweaks: &Tweaks) -> SyncReport {
    let _g = state.sync_lock.lock().await;
    let mut report = SyncReport::default();
    let Some(account) = state.account() else {
        for k in kinds {
            report.errors.insert(k.to_string(), "로그인하지 않았습니다".into());
        }
        return report;
    };
    let path = sync_path(&state.dir, &account);
    let mut file = load_file(&path);
    let client = Client {
        http: match reqwest::Client::builder().timeout(Duration::from_secs(15)).build() {
            Ok(c) => c,
            Err(e) => {
                report.errors.insert("all".into(), e.to_string());
                return report;
            }
        },
        base: state.settings.read().unwrap().server_url.clone(),
        token,
    };
    for kind in kinds {
        let mut ks = file.kinds.get(*kind).cloned().unwrap_or_default();
        match sync_kind(state, &client, kind, &mut ks, tweaks).await {
            Ok(changed) => {
                if changed {
                    report.changed.push(kind.to_string());
                }
            }
            Err(e) => {
                tracing::warn!(kind, error = %e, "개인 설정을 서버와 맞추지 못했습니다");
                report.errors.insert(kind.to_string(), e);
            }
        }
        if *kind == KIND_VPN_PROFILES {
            report.pending_vpn = pending_vpn(&ks);
        }
        file.kinds.insert(kind.to_string(), ks);
    }
    if let Err(e) = save_file(&path, &file) {
        tracing::warn!(error = %e, "맞춘 기록을 저장하지 못했습니다");
    }
    report
}

/// 서버에는 있고 이 기기에는 없는(지난번 맞춘 상태에 없는) 비밀이 필요한 VPN 프로필.
fn pending_vpn(ks: &KindState) -> Vec<Value> {
    ks.remote
        .iter()
        .filter(|(k, v)| !ks.base.contains_key(*k) && needs_secret(v))
        .map(|(k, v)| json!({"key": k, "engine": v["engine"], "name": v["name"], "settings": v["settings"]}))
        .collect()
}

/// 마지막으로 본 서버의 VPN 프로필 하나(가져오기용).
pub fn cached_remote_vpn(state: &AppState, key: &str) -> Option<Value> {
    let account = state.account()?;
    load_file(&sync_path(&state.dir, &account)).kinds.get(KIND_VPN_PROFILES)?.remote.get(key).cloned()
}

/// 이 기기 항목 읽기.
async fn read_local(state: &AppState, kind: &str) -> Result<(Items, Option<LocalVpn>), String> {
    match kind {
        KIND_TERM_CONNECTIONS => Ok((flatten_tree(&state.term.personal_root()), None)),
        KIND_ROUTES => Ok((local_routes(state).await?, None)),
        KIND_VPN_PROFILES => {
            let v = local_vpn(state).await?;
            Ok((v.items.clone(), Some(v)))
        }
        _ => Err(format!("모르는 종류: {kind}")),
    }
}

/// 합친 결과를 이 기기에 넣는다. 넣은 뒤 이 기기 항목을 돌려준다.
async fn apply_local(state: &AppState, kind: &str, merged: &Items, local: &Items, vpn: Option<&LocalVpn>) -> Result<Items, String> {
    if merged == local {
        return Ok(local.clone());
    }
    match kind {
        KIND_TERM_CONNECTIONS => {
            let root = state.term.personal_root();
            state.term.replace_personal(build_tree(&root, merged)).map_err(|e| e.to_string())?;
            Ok(flatten_tree(&state.term.personal_root()))
        }
        KIND_ROUTES => {
            // 켜고 끄기는 이 기기만의 값이라 서버와 맞추지 않는다. 합친 결과를 넣을 때 이 기기에서 끈 규칙은 그대로 끈다.
            let current = agent_call(state, json!({"cmd": "user_routes", "op": "list"})).await?;
            let off: std::collections::HashSet<String> = current["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["enabled"].as_bool() == Some(false))
                .filter_map(|r| r["prefix"].as_str().map(str::to_string))
                .collect();
            let items: Vec<Value> = merged
                .values()
                .map(|v| {
                    let mut v = v.clone();
                    if v["prefix"].as_str().is_some_and(|p| off.contains(p)) {
                        v["enabled"] = json!(false);
                    }
                    v
                })
                .collect();
            agent_call(state, json!({"cmd": "user_routes", "op": "replace", "items": items})).await?;
            local_routes(state).await
        }
        KIND_VPN_PROFILES => {
            let vpn = vpn.expect("VPN 종류는 이 기기 목록을 함께 읽는다");
            for (k, v) in merged {
                let name = v["name"].as_str().unwrap_or("");
                let host = vpn.ts_hostnames.get(name).map(String::as_str);
                match local.get(k) {
                    Some(l) if l == v => {}
                    // 바뀐 설정: 저장된 비밀을 그대로 쓰며 다시 가져온다.
                    Some(_) => {
                        if let Some(req) = vpn_import_request(v, &VpnSecrets::default(), host) {
                            if let Err(e) = agent_call(state, req).await {
                                tracing::warn!(key = %k, error = %e, "다른 기기에서 바꾼 VPN 설정을 넣지 못했습니다");
                            }
                        }
                    }
                    // 처음 보는 프로필: 비밀이 필요 없는 것만 바로 만든다.
                    None if !needs_secret(v) => {
                        if let Some(req) = vpn_import_request(v, &VpnSecrets::default(), None) {
                            if let Err(e) = agent_call(state, req).await {
                                tracing::warn!(key = %k, error = %e, "다른 기기의 VPN 프로필을 만들지 못했습니다");
                            }
                        }
                    }
                    None => {}
                }
            }
            for (k, l) in local {
                // 다른 기기에서 지웠다. 연결 중이면 남겨 둔다(다음 맞추기 때 다시 올라간다).
                if !merged.contains_key(k) && !vpn.connected.contains(k) {
                    if let Some(req) = vpn_remove_request(l) {
                        if let Err(e) = agent_call(state, req).await {
                            tracing::warn!(key = %k, error = %e, "다른 기기에서 지운 VPN 프로필을 지우지 못했습니다");
                        }
                    }
                }
            }
            Ok(local_vpn(state).await?.items)
        }
        _ => Err(format!("모르는 종류: {kind}")),
    }
}

/// 한 종류. 이 기기가 바뀌었으면 true.
async fn sync_kind(state: &AppState, client: &Client, kind: &str, ks: &mut KindState, tweaks: &Tweaks) -> Result<bool, String> {
    let mut changed = false;
    for _ in 0..4 {
        let doc = client.get(kind).await?;
        let remote = items_of(&doc);
        let (local, vpn) = read_local(state, kind).await?;
        let mut merged = merge3(&ks.base, &local, &remote);
        for k in &tweaks.drop_keys {
            if !local.contains_key(k) {
                merged.remove(k);
            }
        }
        let now_local = apply_local(state, kind, &merged, &local, vpn.as_ref()).await?;
        changed |= now_local != local;
        if merged != remote {
            match client.put(kind, doc.revision, &merged).await? {
                Some(_) => {}
                // 그 사이 다른 기기가 바꿨다. 이 기기에 넣은 것을 기준으로 다시 합친다.
                None => {
                    ks.base = base_after(&merged, &now_local);
                    continue;
                }
            }
        }
        ks.base = base_after(&merged, &now_local);
        ks.remote = merged;
        return Ok(changed);
    }
    Err("다른 기기와 동시에 바꾸고 있어 맞추지 못했습니다. 잠시 뒤 다시 맞춥니다".into())
}

/// 다음 합치기의 기준: 서버와 이 기기가 같은 항목만(가져오지 못한 VPN 프로필은 빼서 "이 기기에서 지움"으로 보지 않는다).
fn base_after(merged: &Items, local: &Items) -> Items {
    merged.iter().filter(|(k, v)| local.get(*k) == Some(*v)).map(|(k, v)| (k.clone(), v.clone())).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn secret_item_keeps_settings_but_not_bookkeeping() {
        let p = serde_json::json!({"name": "office", "host": "vpn.example", "auto_connect": true, "priority": 2, "has_password": false, "warnings": []});
        let v = super::secret_item("forti", &p).unwrap();
        assert_eq!(v, serde_json::json!({"engine": "forti", "name": "office", "settings": {"host": "vpn.example", "auto_connect": true}}));
        let r = super::vpn_import_request(&v, &super::VpnSecrets { password: Some("pw".into()), ..Default::default() }, None).unwrap();
        assert_eq!(r["password"], "pw");
        assert_eq!(r["settings"]["auto_connect"], true);
    }

    use super::*;

    fn items(v: Value) -> Items {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn merge_rules() {
        let base = items(json!({"a": 1, "b": 1, "c": 1, "d": 1}));
        let local = items(json!({"a": 2, "b": 1, "d": 1, "n": 9}));
        let remote = items(json!({"a": 1, "b": 3, "c": 1, "m": 8}));
        // a: 이 기기만 바꿈, b: 서버만 바꿈, c: 이 기기에서 지움, d: 서버에서 지움, n·m: 새로 더함.
        assert_eq!(merge3(&base, &local, &remote), items(json!({"a": 2, "b": 3, "m": 8, "n": 9})));
        // 둘 다 바꾸면 이 기기, 지운 쪽과 바꾼 쪽이 다투면 바꾼 쪽.
        let local = items(json!({"a": 5, "c": 7}));
        let remote = items(json!({"a": 6, "d": 4}));
        let base = items(json!({"a": 1, "c": 1, "d": 1}));
        assert_eq!(merge3(&base, &local, &remote), items(json!({"a": 5, "c": 7, "d": 4})));
        // 처음 맞출 때(기준 없음)는 합집합.
        assert_eq!(merge3(&Items::new(), &items(json!({"x": 1})), &items(json!({"y": 2}))), items(json!({"x": 1, "y": 2})));
    }

    fn node(id: &str, kind: term_model::Kind, children: Vec<Node>) -> Node {
        Node { id: id.into(), name: id.to_uppercase(), kind, note: String::new(), color: String::new(), conn: None, children }
    }

    #[test]
    fn tree_roundtrip_orphans_and_cycles() {
        use term_model::Kind::{Folder, Session};
        let root = node("root", Folder, vec![node("f1", Folder, vec![node("s1", Session, vec![]), node("s2", Session, vec![])]), node("s3", Session, vec![])]);
        let flat = flatten_tree(&root);
        assert_eq!(flat["s2"]["parent"], "f1");
        assert_eq!(flat["s2"]["order"], 1);
        assert_eq!(build_tree(&root, &flat), root);

        // 폴더가 지워졌으면 그 안의 연결은 루트로, 고리는 루트로 끊는다.
        let mut m = flat.clone();
        m.remove("f1");
        let t = build_tree(&root, &m);
        let top: Vec<&str> = t.children.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(top, vec!["s1", "s2", "s3"]);
        let mut m = flat.clone();
        m.insert("f2".into(), json!({"name": "F2", "kind": "folder", "parent": "f3", "order": 0}));
        m.insert("f3".into(), json!({"name": "F3", "kind": "folder", "parent": "f2", "order": 0}));
        let t = build_tree(&root, &m);
        assert_eq!(flatten_tree(&t).len(), 6);
    }

    #[test]
    fn vpn_values_and_requests() {
        let p = json!({"name": "office", "priority": 3, "host": "vpn.example.com", "port": 443, "username": "kim", "realm": "", "options": {}});
        let (k, v) = vpn_value("forti", &p).unwrap();
        assert_eq!(k, "forti:office");
        assert!(v["settings"].get("priority").is_none() && v["settings"].get("name").is_none());
        let r = vpn_import_request(&v, &VpnSecrets { password: Some("pw".into()), ..Default::default() }, None).unwrap();
        assert_eq!((r["cmd"].as_str(), r["password"].as_str(), r["settings"]["host"].as_str()), (Some("forti_import"), Some("pw"), Some("vpn.example.com")));
        assert!(serde_json::from_value::<Request>(r).is_ok());

        let (_, v) = vpn_value("ac", &json!({"name": "c", "priority": 1, "server": "https://a", "username": "u", "has_password": true, "routes": []})).unwrap();
        assert!(v["settings"].get("has_password").is_none());
        let r = vpn_import_request(&v, &VpnSecrets::default(), None).unwrap();
        assert!(r["profile"].get("password").is_none());
        assert!(serde_json::from_value::<Request>(r).is_ok());

        let (_, v) = vpn_value("ts", &json!({"name": "home", "priority": 1, "hostname": "my-mac", "accept_routes": true, "auto_connect": true})).unwrap();
        assert_eq!(v["settings"], json!({"accept_routes": true}), "기기 이름·자동 연결은 기기마다 다르다");
        let r = vpn_import_request(&v, &VpnSecrets::default(), Some("my-mac")).unwrap();
        assert_eq!(r, json!({"cmd": "tailscale", "op": "add", "name": "home", "accept_routes": true, "hostname": "my-mac"}));
        assert!(!needs_secret(&v));

        let (_, v) = vpn_value("axgate", &json!({"name": "ax", "priority": 2, "host": "h", "port": 1, "username": "u"})).unwrap();
        let r = vpn_import_request(&v, &VpnSecrets { password: Some("p".into()), vpn_key: Some("k".into()), tunnel_key: None }, None).unwrap();
        assert_eq!(r["secrets"], json!({"password": "p", "vpn_key": "k"}));
        assert_eq!(r["profile"]["name"], "ax");
    }

    #[test]
    fn base_skips_items_not_on_this_device() {
        let merged = items(json!({"forti:a": 1, "ts:b": 2}));
        let local = items(json!({"ts:b": 2}));
        assert_eq!(base_after(&merged, &local), items(json!({"ts:b": 2})));
        let ks = KindState {
            base: base_after(&merged, &local),
            remote: items(json!({"forti:a": {"engine": "forti", "name": "a", "settings": {}}, "ts:b": {"engine": "ts", "name": "b"}})),
        };
        let p = pending_vpn(&ks);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0]["key"], "forti:a");
    }
}
