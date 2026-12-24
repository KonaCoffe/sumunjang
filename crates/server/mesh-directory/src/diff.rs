//! 정책 차이: 변경 전후의 기기별 [`CompiledPolicy`]를 비교해 "누가 무엇을 얻고 잃는지"를 만든다.
//!
//! 패킷 필터와 출구 허용은 출발 주소 하나 단위로, 출구 경로는 접두사 하나 단위로 펼쳐서 비교한다.
//! 그래서 규칙 하나에 출발지가 하나 늘어도 "그 출발지 추가" 한 줄로 나온다.

use ipnet::IpNet;
use mesh_proto::policy::{CompiledPolicy, DeviceInfo, OnFailure, Proto};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// 비교 단위 하나.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiffItem {
    /// 통신할 수 있는 피어.
    Peer { peer: String },
    /// 들어오는 허용: `src`에서 `dst`로.
    Inbound { src: IpNet, dst: Vec<IpNet>, proto: String, ports: Vec<String> },
    /// 출구 경로: `prefix`를 `via` 순서로.
    Route { rule_id: String, priority: i32, prefix: IpNet, via: Vec<String>, on_failure: String },
    /// 출구 노드로서의 허용: `src`에서 `dst`로 내보냄.
    Grant { rule_id: String, src: IpNet, dst: Vec<IpNet>, snat: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceDiff {
    pub device_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_sub: Option<String>,
    pub added: Vec<DiffItem>,
    pub removed: Vec<DiffItem>,
}

/// 같은 변화를 겪는 기기 묶음(콘솔의 "dev 그룹: + 203.0.113.0/24 → exit-gw" 줄).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffGroup {
    pub device_ids: Vec<String>,
    /// 사람이 읽는 줄. `+ `는 얻음, `− `는 잃음.
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct PolicyDiff {
    /// 영향받는 기기 수.
    pub affected: usize,
    pub devices: Vec<DeviceDiff>,
    pub groups: Vec<DiffGroup>,
}

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Any => "any",
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
        Proto::Icmp => "icmp",
    }
}

fn failure_name(f: OnFailure) -> &'static str {
    match f {
        OnFailure::Block => "block",
        OnFailure::Next => "next",
        OnFailure::Direct => "direct",
    }
}

fn items(p: &CompiledPolicy) -> BTreeSet<DiffItem> {
    let mut out = BTreeSet::new();
    out.extend(p.visible_peers.iter().map(|v| DiffItem::Peer { peer: v.clone() }));
    for f in &p.packet_filter {
        let ports: Vec<String> = f
            .ports
            .iter()
            .map(|r| if r.first == r.last { r.first.to_string() } else { format!("{}-{}", r.first, r.last) })
            .collect();
        for s in &f.src {
            out.insert(DiffItem::Inbound { src: *s, dst: f.dst.clone(), proto: proto_name(f.proto).into(), ports: ports.clone() });
        }
    }
    for r in &p.egress_routes {
        for prefix in &r.prefixes {
            out.insert(DiffItem::Route {
                rule_id: r.rule_id.clone(),
                priority: r.priority,
                prefix: *prefix,
                via: r.via.clone(),
                on_failure: failure_name(r.on_failure).into(),
            });
        }
    }
    for g in &p.egress_grants {
        for s in &g.src {
            out.insert(DiffItem::Grant { rule_id: g.rule_id.clone(), src: *s, dst: g.dst.clone(), snat: g.snat });
        }
    }
    out
}

struct Names<'a> {
    by_id: HashMap<&'a str, &'a str>,
    by_addr: HashMap<IpNet, &'a str>,
}

impl Names<'_> {
    fn device(&self, id: &str) -> String {
        self.by_id.get(id).map(|s| s.to_string()).unwrap_or_else(|| id.to_string())
    }
    fn addr(&self, a: &IpNet) -> String {
        match self.by_addr.get(a) {
            Some(n) => format!("{n}({a})"),
            None => a.to_string(),
        }
    }
}

fn join(v: &[IpNet]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

fn describe(item: &DiffItem, added: bool, n: &Names) -> String {
    let sign = if added { "+" } else { "−" };
    match item {
        DiffItem::Peer { peer } => format!("{sign} 피어 {}", n.device(peer)),
        DiffItem::Inbound { src, dst, proto, ports } => {
            let port = if ports.is_empty() { String::new() } else { format!("/{}", ports.join(",")) };
            let verb = if added { "허용" } else { "허용 해제" };
            format!("{sign} {}에서 {} {proto}{port} 들어옴 {verb}", n.addr(src), join(dst))
        }
        DiffItem::Route { rule_id, prefix, via, on_failure, .. } => {
            if added {
                let via = if via.is_empty() {
                    "쓸 수 있는 출구 없음(차단)".to_string()
                } else {
                    via.iter().map(|v| n.device(v)).collect::<Vec<_>>().join(" → ")
                };
                format!("{sign} {prefix} → {via} 로 나감 (규칙 {rule_id}, 장애 시 {on_failure})")
            } else {
                format!("{sign} {prefix} 출구 경로 해제 (규칙 {rule_id})")
            }
        }
        DiffItem::Grant { rule_id, src, dst, .. } => {
            let verb = if added { "대신 내보냄" } else { "대신 내보내기 해제" };
            format!("{sign} 출구 허용: {} → {} {verb} (규칙 {rule_id})", n.addr(src), join(dst))
        }
    }
}

/// `before`와 `after`는 `devices`와 같은 순서여야 한다.
pub fn diff(devices: &[DeviceInfo], before: &[CompiledPolicy], after: &[CompiledPolicy]) -> PolicyDiff {
    let names = Names {
        by_id: devices.iter().map(|d| (d.device_id.as_str(), d.name.as_str())).collect(),
        by_addr: devices.iter().flat_map(|d| d.addresses.iter().map(move |a| (*a, d.name.as_str()))).collect(),
    };
    let mut out = PolicyDiff::default();
    let mut grouped: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for (i, d) in devices.iter().enumerate() {
        let empty = CompiledPolicy::default();
        let (b, a) = (items(before.get(i).unwrap_or(&empty)), items(after.get(i).unwrap_or(&empty)));
        let added: Vec<DiffItem> = a.difference(&b).cloned().collect();
        let removed: Vec<DiffItem> = b.difference(&a).cloned().collect();
        if added.is_empty() && removed.is_empty() {
            continue;
        }
        let lines: Vec<String> = added
            .iter()
            .map(|x| describe(x, true, &names))
            .chain(removed.iter().map(|x| describe(x, false, &names)))
            .collect();
        grouped.entry(lines).or_default().push(d.device_id.clone());
        out.devices.push(DeviceDiff { device_id: d.device_id.clone(), name: d.name.clone(), user_sub: d.user_sub.clone(), added, removed });
    }
    out.affected = out.devices.len();
    let mut groups: Vec<DiffGroup> = grouped.into_iter().map(|(lines, device_ids)| DiffGroup { device_ids, lines }).collect();
    groups.sort_by(|a, b| b.device_ids.len().cmp(&a.device_ids.len()).then_with(|| a.lines.cmp(&b.lines)));
    out.groups = groups;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_proto::control::Os;
    use mesh_proto::keys::NodeKey;
    use mesh_proto::policy::{EgressRoute, FilterRule, PortRange};

    fn dev(id: &str, addr: &str) -> DeviceInfo {
        DeviceInfo {
            device_id: id.into(),
            name: format!("{id}-name"),
            node_key: NodeKey([1; 32]),
            addresses: vec![addr.parse().unwrap()],
            os: Os::Macos,
            user_sub: None,
            user_groups: vec![],
            tags: vec![],
            online: true,
            remote_port: None,
            super_admin: false,
        }
    }

    #[test]
    fn diff_lines_and_grouping() {
        let devices = vec![dev("a", "100.64.0.1/32"), dev("b", "100.64.0.2/32"), dev("c", "100.64.0.3/32")];
        let route = EgressRoute {
            rule_id: "r10".into(),
            priority: 10,
            prefixes: vec!["203.0.113.0/24".parse().unwrap()],
            via: vec!["c".into()],
            on_failure: OnFailure::Block,
            locked: true,
        };
        let before = vec![CompiledPolicy::default(), CompiledPolicy::default(), CompiledPolicy::default()];
        let with_route = CompiledPolicy { visible_peers: vec!["c".into()], egress_routes: vec![route], ..Default::default() };
        let filter = CompiledPolicy {
            packet_filter: vec![FilterRule {
                src: vec!["100.64.0.1/32".parse().unwrap(), "100.64.0.2/32".parse().unwrap()],
                dst: vec!["100.64.0.3/32".parse().unwrap()],
                proto: Proto::Tcp,
                ports: vec![PortRange::single(22)],
            }],
            ..Default::default()
        };
        let after = vec![with_route.clone(), with_route, filter];
        let d = diff(&devices, &before, &after);
        assert_eq!(d.affected, 3);
        assert_eq!(d.groups.len(), 2);
        assert_eq!(d.groups[0].device_ids, vec!["a", "b"]);
        assert!(d.groups[0].lines.contains(&"+ 203.0.113.0/24 → c-name 로 나감 (규칙 r10, 장애 시 block)".to_string()), "{:?}", d.groups[0].lines);
        assert!(d.groups[1].lines.contains(&"+ a-name(100.64.0.1/32)에서 100.64.0.3/32 tcp/22 들어옴 허용".to_string()));

        // 거꾸로 보면 잃는 쪽.
        let back = diff(&devices, &after, &before);
        assert!(back.groups[0].lines.contains(&"− 203.0.113.0/24 출구 경로 해제 (규칙 r10)".to_string()));
        assert_eq!(diff(&devices, &after, &after).affected, 0);
    }
}
