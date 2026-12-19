//! 기준정보 엔티티, 변경 적용, 전체 검증, 경고, 스냅샷 만들기.

use crate::dsl::{parse_date, Expr, ExprError, Subject};
use chrono::NaiveDate;
use ipnet::IpNet;
use mesh_proto::directory::{
    AccessDef, AccessTarget, DirectorySnapshot, EgressNodeDef, EgressRuleDef, Selector, ServiceDef, ServiceHost,
    SubnetDef, UserMembership,
};
use mesh_proto::policy::Proto;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

/// `mesh-identity` 사용자의 참조와 속성 캐시. 키는 SSO `sub`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub sub: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    /// SSO 토큰의 `groups` 클레임.
    #[serde(default)]
    pub groups: Vec<String>,
    /// 부서, 소속 사이트, 상태 같은 자유 키.
    #[serde(default)]
    pub attributes: BTreeMap<String, Json>,
    #[serde(default = "yes")]
    pub active: bool,
}

/// 조건식으로 정의하는 그룹.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupRule {
    pub id: String,
    #[serde(rename = "match")]
    pub expr: String,
    #[serde(default)]
    pub description: String,
    /// 이 속성의 날짜가 지나면 소속에서 빠진다(예: `guest_until`). 속성이 없으면 소속 아님.
    #[serde(default)]
    pub expires_field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// 사이트 라우터 기기 ID.
    #[serde(default)]
    pub router: Option<String>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subnet {
    pub id: String,
    pub site_id: String,
    pub cidr: IpNet,
    #[serde(default)]
    pub description: String,
}

pub type Service = ServiceDef;
pub type Access = AccessDef;
pub type EgressNode = EgressNodeDef;
pub type EgressRule = EgressRuleDef;

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    User,
    Group,
    Site,
    Subnet,
    Service,
    Access,
    EgressNode,
    EgressRule,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::User => "user",
            Kind::Group => "group",
            Kind::Site => "site",
            Kind::Subnet => "subnet",
            Kind::Service => "service",
            Kind::Access => "access",
            Kind::EgressNode => "egress_node",
            Kind::EgressRule => "egress_rule",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "user" => Kind::User,
            "group" => Kind::Group,
            "site" => Kind::Site,
            "subnet" => Kind::Subnet,
            "service" => Kind::Service,
            "access" => Kind::Access,
            "egress_node" => Kind::EgressNode,
            "egress_rule" => Kind::EgressRule,
            _ => return None,
        })
    }
}

/// 기준정보 전체(메모리).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Model {
    pub users: BTreeMap<String, User>,
    pub groups: BTreeMap<String, GroupRule>,
    pub sites: BTreeMap<String, Site>,
    pub subnets: BTreeMap<String, Subnet>,
    pub services: BTreeMap<String, Service>,
    pub access: BTreeMap<String, Access>,
    pub egress_nodes: BTreeMap<String, EgressNode>,
    pub egress_rules: BTreeMap<String, EgressRule>,
}

/// 엔티티 종류마다의 공통 동작.
pub trait Entity: Serialize + DeserializeOwned + Clone + PartialEq + Send + Sync + 'static {
    const KIND: Kind;
    /// JSON에서 ID가 들어 있는 필드 이름.
    const ID_FIELD: &'static str = "id";
    fn id(&self) -> &str;
    fn table(m: &Model) -> &BTreeMap<String, Self>;
    fn table_mut(m: &mut Model) -> &mut BTreeMap<String, Self>;
    /// 목록 검색(`?q=`)에 쓰는 글.
    fn search_text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

macro_rules! entity {
    ($t:ty, $kind:expr, $field:ident) => {
        impl Entity for $t {
            const KIND: Kind = $kind;
            fn id(&self) -> &str {
                &self.id
            }
            fn table(m: &Model) -> &BTreeMap<String, Self> {
                &m.$field
            }
            fn table_mut(m: &mut Model) -> &mut BTreeMap<String, Self> {
                &mut m.$field
            }
        }
    };
}

impl Entity for User {
    const KIND: Kind = Kind::User;
    const ID_FIELD: &'static str = "sub";
    fn id(&self) -> &str {
        &self.sub
    }
    fn table(m: &Model) -> &BTreeMap<String, Self> {
        &m.users
    }
    fn table_mut(m: &mut Model) -> &mut BTreeMap<String, Self> {
        &mut m.users
    }
}
entity!(GroupRule, Kind::Group, groups);
entity!(Site, Kind::Site, sites);
entity!(Subnet, Kind::Subnet, subnets);
entity!(Service, Kind::Service, services);
entity!(Access, Kind::Access, access);
entity!(EgressNode, Kind::EgressNode, egress_nodes);
entity!(EgressRule, Kind::EgressRule, egress_rules);

/// 변경 하나. 콘솔은 여러 개를 묶어 미리보기한 뒤 그대로 적용한다.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Change {
    /// 없어야 한다.
    Create { kind: Kind, data: Json },
    /// 있어야 한다.
    Update { kind: Kind, data: Json },
    /// 있으면 바꾸고 없으면 만든다(동기화용).
    Upsert { kind: Kind, data: Json },
    /// 있어야 한다.
    Delete { kind: Kind, id: String },
}

/// 감사 기록 한 줄이 될 변경 결과.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Applied {
    pub kind: Kind,
    pub id: String,
    /// create, update, delete
    pub action: &'static str,
    pub before: Option<Json>,
    pub after: Option<Json>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum ChangeError {
    #[error("{kind} '{id}'이(가) 없습니다")]
    NotFound { kind: &'static str, id: String },
    #[error("{kind} '{id}'이(가) 이미 있습니다")]
    Exists { kind: &'static str, id: String },
    #[error("{0}")]
    BadData(String),
}

impl Model {
    /// 변경을 차례로 적용한다. 바뀐 것이 없는 변경은 결과에 넣지 않는다.
    pub fn apply(&mut self, changes: &[Change]) -> Result<Vec<Applied>, ChangeError> {
        let mut out = Vec::new();
        for c in changes {
            let kind = match c {
                Change::Create { kind, .. } | Change::Update { kind, .. } | Change::Upsert { kind, .. } | Change::Delete { kind, .. } => *kind,
            };
            let applied = match kind {
                Kind::User => self.apply_one::<User>(c)?,
                Kind::Group => self.apply_one::<GroupRule>(c)?,
                Kind::Site => self.apply_one::<Site>(c)?,
                Kind::Subnet => self.apply_one::<Subnet>(c)?,
                Kind::Service => self.apply_one::<Service>(c)?,
                Kind::Access => self.apply_one::<Access>(c)?,
                Kind::EgressNode => self.apply_one::<EgressNode>(c)?,
                Kind::EgressRule => self.apply_one::<EgressRule>(c)?,
            };
            out.extend(applied);
        }
        Ok(out)
    }

    fn apply_one<T: Entity>(&mut self, c: &Change) -> Result<Option<Applied>, ChangeError> {
        let kind = T::KIND.as_str();
        let parse = |data: &Json| -> Result<T, ChangeError> {
            serde_json::from_value::<T>(data.clone()).map_err(|e| ChangeError::BadData(format!("{kind}: {e}")))
        };
        let table = T::table_mut(self);
        let (id, before, after, action) = match c {
            Change::Delete { id, .. } => {
                let old = table.remove(id).ok_or_else(|| ChangeError::NotFound { kind, id: id.clone() })?;
                (id.clone(), Some(old), None, "delete")
            }
            Change::Create { data, .. } | Change::Update { data, .. } | Change::Upsert { data, .. } => {
                let item = parse(data)?;
                let id = item.id().to_string();
                let old = table.get(&id).cloned();
                match (c, &old) {
                    (Change::Create { .. }, Some(_)) => return Err(ChangeError::Exists { kind, id }),
                    (Change::Update { .. }, None) => return Err(ChangeError::NotFound { kind, id }),
                    _ => {}
                }
                if old.as_ref() == Some(&item) {
                    return Ok(None);
                }
                table.insert(id.clone(), item.clone());
                let action = if old.is_some() { "update" } else { "create" };
                (id, old, Some(item), action)
            }
        };
        let json = |v: &T| serde_json::to_value(v).unwrap_or(Json::Null);
        Ok(Some(Applied { kind: T::KIND, id, action, before: before.as_ref().map(json), after: after.as_ref().map(json) }))
    }
}

// ---------------------------------------------------------------- 검증

/// 저장을 막는 오류.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationError {
    pub kind: Kind,
    pub id: String,
    pub field: String,
    pub message: String,
    /// 조건식 오류면 위치.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expr_error: Option<ExprError>,
}

/// 저장은 되지만 알려야 하는 것.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Warning {
    /// egress_overlap, egress_shadowed, subnet_overlap, broad_egress_node, address_outside_subnets
    pub code: &'static str,
    pub kind: Kind,
    /// 관련 엔티티 ID(첫째가 경고의 주인).
    pub ids: Vec<String>,
    pub message: String,
}

const SERVICE_KINDS: &[&str] = &["ssh", "sftp", "rdp", "vnc", "sumunjang-remote", "http", "https", "custom"];

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= 64
        && id.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
}

struct V<'a> {
    errors: Vec<ValidationError>,
    m: &'a Model,
}

impl V<'_> {
    fn push(&mut self, kind: Kind, id: &str, field: &str, message: impl Into<String>) {
        self.errors.push(ValidationError { kind, id: id.into(), field: field.into(), message: message.into(), expr_error: None });
    }

    fn id(&mut self, kind: Kind, id: &str, field: &str) {
        if !valid_id(id) {
            self.push(kind, id, field, "ID는 1~64자의 글자, 숫자, '-', '_', '.', ':', '@'만 쓸 수 있습니다");
        }
    }

    /// CIDR 형식 점검: 호스트 비트, 0/0.
    fn cidr(&mut self, kind: Kind, id: &str, field: &str, p: &IpNet, allow_default: bool) {
        if p.trunc() != *p {
            self.push(kind, id, field, format!("{p}에 호스트 비트가 남아 있습니다. {}로 쓰세요", p.trunc()));
        }
        if !allow_default && p.prefix_len() == 0 {
            self.push(kind, id, field, format!("{p}(모든 주소)는 쓸 수 없습니다. 목적지 접두사를 좁혀 주세요"));
        }
    }

    fn selector(&mut self, kind: Kind, id: &str, field: &str, s: &Selector) {
        match s {
            Selector::Group { id: g } if !self.m.groups.contains_key(g) => {
                self.push(kind, id, field, format!("그룹 '{g}'이(가) 없습니다"))
            }
            Selector::Tag { tag } if tag.trim().is_empty() => self.push(kind, id, field, "빈 태그"),
            Selector::Device { id: d } if d.trim().is_empty() => self.push(kind, id, field, "빈 기기 ID"),
            Selector::User { sub } if sub.trim().is_empty() => self.push(kind, id, field, "빈 사용자"),
            _ => {}
        }
    }
}

impl Model {
    /// 전체 검증. 오류가 하나라도 있으면 저장하지 않는다.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut v = V { errors: Vec::new(), m: self };

        for u in self.users.values() {
            if u.sub.trim().is_empty() {
                v.push(Kind::User, &u.sub, "sub", "sub가 비어 있습니다");
            }
        }
        for g in self.groups.values() {
            v.id(Kind::Group, &g.id, "id");
            if let Err(e) = Expr::parse(&g.expr) {
                v.errors.push(ValidationError {
                    kind: Kind::Group,
                    id: g.id.clone(),
                    field: "match".into(),
                    message: e.to_string(),
                    expr_error: Some(e),
                });
            }
            if let Some(f) = &g.expires_field {
                if f.trim().is_empty() {
                    v.push(Kind::Group, &g.id, "expires_field", "빈 속성 이름");
                }
            }
        }
        for s in self.sites.values() {
            v.id(Kind::Site, &s.id, "id");
            if s.router.as_deref().is_some_and(|r| r.trim().is_empty()) {
                v.push(Kind::Site, &s.id, "router", "빈 기기 ID");
            }
        }
        for s in self.subnets.values() {
            v.id(Kind::Subnet, &s.id, "id");
            if !self.sites.contains_key(&s.site_id) {
                v.push(Kind::Subnet, &s.id, "site_id", format!("사이트 '{}'이(가) 없습니다", s.site_id));
            }
            v.cidr(Kind::Subnet, &s.id, "cidr", &s.cidr, false);
        }
        for s in self.services.values() {
            v.id(Kind::Service, &s.id, "id");
            if !SERVICE_KINDS.contains(&s.kind.as_str()) {
                v.push(Kind::Service, &s.id, "kind", format!("종류는 {} 중 하나여야 합니다", SERVICE_KINDS.join(", ")));
            }
            if matches!(s.proto, Proto::Tcp | Proto::Udp) && s.port == 0 {
                v.push(Kind::Service, &s.id, "port", "포트가 0입니다");
            }
            if let ServiceHost::Device { id } = &s.host {
                if id.trim().is_empty() {
                    v.push(Kind::Service, &s.id, "host", "빈 기기 ID");
                }
            }
        }
        for a in self.access.values() {
            v.id(Kind::Access, &a.id, "id");
            if a.from.is_empty() {
                v.push(Kind::Access, &a.id, "from", "출발 대상이 비어 있습니다");
            }
            if a.to.is_empty() {
                v.push(Kind::Access, &a.id, "to", "목적지가 비어 있습니다");
            }
            for s in &a.from {
                v.selector(Kind::Access, &a.id, "from", s);
            }
            for t in &a.to {
                let missing = match t {
                    AccessTarget::Group { id } => (!self.groups.contains_key(id)).then(|| format!("그룹 '{id}'")),
                    AccessTarget::Service { id } => (!self.services.contains_key(id)).then(|| format!("서비스 '{id}'")),
                    AccessTarget::Subnet { id } => (!self.subnets.contains_key(id)).then(|| format!("서브넷 '{id}'")),
                    AccessTarget::Site { id } => (!self.sites.contains_key(id)).then(|| format!("사이트 '{id}'")),
                    AccessTarget::Tag { tag } => tag.trim().is_empty().then(|| "빈 태그".to_string()),
                    AccessTarget::Device { id } => id.trim().is_empty().then(|| "빈 기기 ID".to_string()),
                    AccessTarget::User { sub } => sub.trim().is_empty().then(|| "빈 사용자".to_string()),
                };
                if let Some(what) = missing {
                    v.push(Kind::Access, &a.id, "to", format!("{what}이(가) 없습니다"));
                }
            }
            for p in &a.ports {
                if p.first > p.last {
                    v.push(Kind::Access, &a.id, "ports", format!("포트 범위 {}-{}의 순서가 거꾸로입니다", p.first, p.last));
                }
            }
        }
        let mut devices_seen: BTreeMap<&str, &str> = BTreeMap::new();
        for n in self.egress_nodes.values() {
            v.id(Kind::EgressNode, &n.id, "id");
            if n.device.trim().is_empty() {
                v.push(Kind::EgressNode, &n.id, "device", "빈 기기 ID");
            } else if let Some(other) = devices_seen.insert(&n.device, &n.id) {
                v.push(Kind::EgressNode, &n.id, "device", format!("기기 '{}'은(는) 이미 출구 노드 '{other}'입니다", n.device));
            }
            if n.allowed_prefixes.is_empty() {
                v.push(Kind::EgressNode, &n.id, "allowed_prefixes", "허용 범위가 비어 있습니다");
            }
            for p in &n.allowed_prefixes {
                v.cidr(Kind::EgressNode, &n.id, "allowed_prefixes", p, true);
            }
        }
        for r in self.egress_rules.values() {
            v.id(Kind::EgressRule, &r.id, "id");
            if !(0..=1_000_000).contains(&r.priority) {
                v.push(Kind::EgressRule, &r.id, "priority", "우선순위는 0~1000000이어야 합니다");
            }
            if r.matches.is_empty() {
                v.push(Kind::EgressRule, &r.id, "match", "목적지가 비어 있습니다");
            }
            for p in &r.matches {
                v.cidr(Kind::EgressRule, &r.id, "match", p, false);
            }
            if r.via.is_empty() {
                v.push(Kind::EgressRule, &r.id, "via", "출구 노드가 비어 있습니다");
            }
            if r.apply_to.is_empty() {
                v.push(Kind::EgressRule, &r.id, "apply_to", "적용 대상이 비어 있습니다");
            }
            for s in &r.apply_to {
                v.selector(Kind::EgressRule, &r.id, "apply_to", s);
            }
            let mut seen = BTreeSet::new();
            for node_id in &r.via {
                if !seen.insert(node_id) {
                    v.push(Kind::EgressRule, &r.id, "via", format!("출구 노드 '{node_id}'이(가) 두 번 들어 있습니다"));
                    continue;
                }
                let Some(node) = self.egress_nodes.get(node_id) else {
                    v.push(Kind::EgressRule, &r.id, "via", format!("출구 노드 '{node_id}'이(가) 없습니다"));
                    continue;
                };
                // 출구 노드의 허용 범위(상한)를 넘는 목적지는 저장하지 않는다.
                for p in &r.matches {
                    if !node.allowed_prefixes.iter().any(|a| a.contains(&p.trunc())) {
                        v.push(
                            Kind::EgressRule,
                            &r.id,
                            "match",
                            format!(
                                "{p}은(는) 출구 노드 '{node_id}'의 허용 범위({}) 밖입니다",
                                join(&node.allowed_prefixes)
                            ),
                        );
                    }
                }
            }
        }
        v.errors
    }

    /// 저장은 되지만 알려야 하는 것들.
    pub fn warnings(&self) -> Vec<Warning> {
        let mut out = Vec::new();
        let rules: Vec<&EgressRule> = self.egress_rules.values().filter(|r| r.enabled).collect();
        for (i, a) in rules.iter().enumerate() {
            for b in &rules[i + 1..] {
                for pa in &a.matches {
                    for pb in &b.matches {
                        let (pa, pb) = (pa.trunc(), pb.trunc());
                        if !(pa.contains(&pb) || pb.contains(&pa)) {
                            continue;
                        }
                        if a.priority == b.priority {
                            let message = if pa == pb {
                                format!(
                                    "규칙 '{}'와(과) '{}'이(가) 우선순위 {}에서 같은 접두사 {pa}를 씁니다. ID 순서로 '{}'이(가) 이깁니다",
                                    a.id, b.id, a.priority, a.id
                                )
                            } else {
                                let (win, wp) = if pa.prefix_len() > pb.prefix_len() { (&a.id, pa) } else { (&b.id, pb) };
                                format!(
                                    "규칙 '{}'({pa})와(과) '{}'({pb})이(가) 우선순위 {}에서 겹칩니다. 더 긴 접두사 {wp}의 '{win}'이(가) 이깁니다",
                                    a.id, b.id, a.priority
                                )
                            };
                            out.push(Warning { code: "egress_overlap", kind: Kind::EgressRule, ids: vec![a.id.clone(), b.id.clone()], message });
                        } else {
                            let (hi, hp, lo, lp) = if a.priority < b.priority { (a, pa, b, pb) } else { (b, pb, a, pa) };
                            if hp.contains(&lp) {
                                out.push(Warning {
                                    code: "egress_shadowed",
                                    kind: Kind::EgressRule,
                                    ids: vec![lo.id.clone(), hi.id.clone()],
                                    message: format!(
                                        "규칙 '{}'의 {lp}은(는) 우선순위가 더 높은 '{}'({}, {hp})에 덮여, 두 규칙이 함께 적용되는 기기에서는 쓰이지 않습니다",
                                        lo.id, hi.id, hi.priority
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        let subnets: Vec<&Subnet> = self.subnets.values().collect();
        for (i, a) in subnets.iter().enumerate() {
            for b in &subnets[i + 1..] {
                if a.site_id != b.site_id && (a.cidr.contains(&b.cidr) || b.cidr.contains(&a.cidr)) {
                    out.push(Warning {
                        code: "subnet_overlap",
                        kind: Kind::Subnet,
                        ids: vec![a.id.clone(), b.id.clone()],
                        message: format!(
                            "사이트 '{}'의 {}와(과) 사이트 '{}'의 {}가 겹칩니다. 라우팅이 충돌할 수 있습니다",
                            a.site_id, a.cidr, b.site_id, b.cidr
                        ),
                    });
                }
            }
        }
        for n in self.egress_nodes.values() {
            if n.allowed_prefixes.iter().any(|p| p.prefix_len() == 0) {
                out.push(Warning {
                    code: "broad_egress_node",
                    kind: Kind::EgressNode,
                    ids: vec![n.id.clone()],
                    message: format!("출구 노드 '{}'의 허용 범위가 모든 주소입니다. 규칙을 잘못 넣으면 범용 출구가 됩니다", n.id),
                });
            }
        }
        for s in self.services.values() {
            if let ServiceHost::Address { addr } = &s.host {
                let routed = self.subnets.values().any(|sn| {
                    sn.cidr.contains(addr) && self.sites.get(&sn.site_id).is_some_and(|site| site.router.is_some())
                });
                if !routed {
                    out.push(Warning {
                        code: "address_outside_subnets",
                        kind: Kind::Service,
                        ids: vec![s.id.clone()],
                        message: format!("서비스 '{}'의 주소 {addr}은(는) 라우터가 있는 서브넷 안에 없어 닿을 수 없습니다", s.id),
                    });
                }
            }
        }
        out
    }
}

fn join(p: &[IpNet]) -> String {
    p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

// ---------------------------------------------------------------- 그룹 소속과 스냅샷

/// 사용자 하나가 조건식 하나에 드는지. 비활성 사용자는 어디에도 들지 않는다.
pub fn is_member(expr: &Expr, expires_field: Option<&str>, u: &User, today: NaiveDate) -> Result<bool, ExprError> {
    if !u.active {
        return Ok(false);
    }
    let subject = Subject {
        sub: &u.sub,
        email: &u.email,
        roles: &u.roles,
        groups: &u.groups,
        active: u.active,
        attributes: &u.attributes,
        today,
    };
    if !expr.eval(&subject)? {
        return Ok(false);
    }
    if let Some(field) = expires_field {
        let until = u.attributes.get(field).and_then(|v| v.as_str()).and_then(parse_date);
        return Ok(until.is_some_and(|d| d >= today));
    }
    Ok(true)
}

impl Model {
    /// 사용자별 소속 그룹. 식 평가 오류는 "소속 아님"으로 본다.
    pub fn memberships(&self, today: NaiveDate) -> BTreeMap<String, UserMembership> {
        let exprs: Vec<(&GroupRule, Expr)> =
            self.groups.values().filter_map(|g| Expr::parse(&g.expr).ok().map(|e| (g, e))).collect();
        self.users
            .values()
            .map(|u| {
                let groups = exprs
                    .iter()
                    .filter(|(g, e)| is_member(e, g.expires_field.as_deref(), u, today).unwrap_or(false))
                    .map(|(g, _)| g.id.clone())
                    .collect();
                (u.sub.clone(), UserMembership { active: u.active, groups })
            })
            .collect()
    }

    pub fn snapshot(&self, generation: u64, today: NaiveDate) -> DirectorySnapshot {
        DirectorySnapshot {
            generation,
            users: self.memberships(today),
            subnets: self
                .subnets
                .values()
                .map(|s| SubnetDef {
                    id: s.id.clone(),
                    site_id: s.site_id.clone(),
                    cidr: s.cidr,
                    router: self.sites.get(&s.site_id).and_then(|site| site.router.clone()),
                })
                .collect(),
            services: self.services.values().cloned().collect(),
            access: self.access.values().cloned().collect(),
            egress_nodes: self.egress_nodes.values().cloned().collect(),
            egress_rules: self.egress_rules.values().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_proto::policy::OnFailure;
    use serde_json::json;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    pub(crate) fn sample() -> Model {
        let mut m = Model::default();
        m.apply(&[
            Change::Create { kind: Kind::Group, data: json!({"id": "dev", "match": "dept == \"dev\""}) },
            Change::Create { kind: Kind::EgressNode, data: json!({"id": "exit-gw", "device": "dev-gw", "allowed_prefixes": ["203.0.113.0/24"]}) },
            Change::Create { kind: Kind::EgressNode, data: json!({"id": "office-router", "device": "dev-or", "allowed_prefixes": ["10.20.0.0/16"]}) },
            Change::Create {
                kind: Kind::EgressRule,
                data: json!({"id": "r10", "priority": 10, "match": ["203.0.113.0/24"], "via": ["exit-gw"], "apply_to": [{"kind": "group", "id": "dev"}]}),
            },
        ])
        .unwrap();
        m
    }

    #[test]
    fn apply_tracks_create_update_delete() {
        let mut m = sample();
        let a = m
            .apply(&[Change::Upsert { kind: Kind::Group, data: json!({"id": "dev", "match": "dept == \"개발\""}) }])
            .unwrap();
        assert_eq!(a[0].action, "update");
        assert_eq!(a[0].before.as_ref().unwrap()["match"], "dept == \"dev\"");
        // 같은 값이면 변경 없음.
        assert!(m.apply(&[Change::Upsert { kind: Kind::Group, data: json!({"id": "dev", "match": "dept == \"개발\""}) }]).unwrap().is_empty());
        assert!(matches!(
            m.apply(&[Change::Create { kind: Kind::Group, data: json!({"id": "dev", "match": "true"}) }]),
            Err(ChangeError::Exists { .. })
        ));
        assert!(matches!(m.apply(&[Change::Delete { kind: Kind::Site, id: "x".into() }]), Err(ChangeError::NotFound { .. })));
        assert!(matches!(m.apply(&[Change::Create { kind: Kind::Site, data: json!({"name": 1}) }]), Err(ChangeError::BadData(_))));
    }

    #[test]
    fn egress_rule_over_node_cap_is_rejected() {
        let mut m = sample();
        assert!(m.validate().is_empty());
        m.egress_rules.get_mut("r10").unwrap().matches = vec![net("203.0.0.0/16")];
        let e = m.validate();
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].kind, e[0].field.as_str()), (Kind::EgressRule, "match"));
        assert!(e[0].message.contains("허용 범위"));

        // 노드의 허용 범위를 줄여 기존 규칙이 넘치게 되는 것도 막는다.
        let mut m = sample();
        m.egress_nodes.get_mut("exit-gw").unwrap().allowed_prefixes = vec![net("203.0.113.0/25")];
        assert!(!m.validate().is_empty());
    }

    #[test]
    fn cidr_and_reference_checks() {
        let mut m = sample();
        let r = m.egress_rules.get_mut("r10").unwrap();
        r.matches = vec![net("203.0.113.5/24"), net("0.0.0.0/0")];
        r.via.push("nope".into());
        r.on_failure = OnFailure::Next;
        m.groups.get_mut("dev").unwrap().expr = "dept ==".into();
        let msgs: Vec<String> = m.validate().into_iter().map(|e| e.message).collect();
        assert!(msgs.iter().any(|x| x.contains("203.0.113.0/24로 쓰세요")), "{msgs:?}");
        assert!(msgs.iter().any(|x| x.contains("모든 주소")));
        assert!(msgs.iter().any(|x| x.contains("'nope'")));
        assert!(msgs.iter().any(|x| x.contains("값이 더 필요")));

        // 참조 중인 그룹은 지울 수 없다(검증에서 걸림).
        let mut m = sample();
        m.apply(&[Change::Delete { kind: Kind::Group, id: "dev".into() }]).unwrap();
        assert!(m.validate().iter().any(|e| e.message.contains("그룹 'dev'")));
    }

    #[test]
    fn overlap_and_shadow_warnings() {
        let mut m = sample();
        m.egress_nodes.get_mut("office-router").unwrap().allowed_prefixes = vec![net("10.0.0.0/8")];
        m.apply(&[
            Change::Create {
                kind: Kind::EgressRule,
                data: json!({"id": "wide", "priority": 20, "match": ["10.0.0.0/8"], "via": ["office-router"], "apply_to": [{"kind": "all"}]}),
            },
            Change::Create {
                kind: Kind::EgressRule,
                data: json!({"id": "narrow", "priority": 20, "match": ["10.20.0.0/16"], "via": ["office-router"], "apply_to": [{"kind": "all"}]}),
            },
            Change::Create {
                kind: Kind::EgressRule,
                data: json!({"id": "late", "priority": 30, "match": ["10.30.0.0/16"], "via": ["office-router"], "apply_to": [{"kind": "all"}]}),
            },
        ])
        .unwrap();
        assert!(m.validate().is_empty());
        let w = m.warnings();
        let overlap: Vec<&Warning> = w.iter().filter(|w| w.code == "egress_overlap").collect();
        assert_eq!(overlap.len(), 1);
        assert!(overlap[0].message.contains("'narrow'이(가) 이깁니다"), "{}", overlap[0].message);
        let shadow: Vec<&Warning> = w.iter().filter(|w| w.code == "egress_shadowed").collect();
        assert_eq!(shadow.len(), 1);
        assert_eq!(shadow[0].ids, vec!["late", "wide"]);
        // 우선순위가 다르고 겹치지 않는 r10은 경고 없음.
        assert!(!w.iter().any(|w| w.ids.contains(&"r10".to_string())));
    }

    #[test]
    fn memberships_follow_rules_and_expiry() {
        let mut m = sample();
        m.apply(&[
            Change::Create { kind: Kind::Group, data: json!({"id": "guest", "match": "role == \"guest\"", "expires_field": "guest_until"}) },
            Change::Create { kind: Kind::User, data: json!({"sub": "a", "attributes": {"dept": "dev"}}) },
            Change::Create { kind: Kind::User, data: json!({"sub": "b", "attributes": {"dept": "dev"}, "active": false}) },
            Change::Create { kind: Kind::User, data: json!({"sub": "g1", "attributes": {"role": "guest", "guest_until": "2026-12-31"}}) },
            Change::Create { kind: Kind::User, data: json!({"sub": "g2", "attributes": {"role": "guest", "guest_until": "2026-12-01"}}) },
            Change::Create { kind: Kind::User, data: json!({"sub": "g3", "attributes": {"role": "guest"}}) },
        ])
        .unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 5).unwrap();
        let ms = m.memberships(today);
        assert_eq!(ms["a"].groups, vec!["dev"]);
        assert!(ms["b"].groups.is_empty() && !ms["b"].active);
        assert_eq!(ms["g1"].groups, vec!["guest"]);
        assert!(ms["g2"].groups.is_empty(), "만료됨");
        assert!(ms["g3"].groups.is_empty(), "만료일 없음");
    }
}
