//! 스냅샷 + 기기 목록을 한 번 풀어 둔 색인. 기기별 계산은 이 색인을 읽기만 한다.
//!
//! 비용: 색인 만들기는 O(기기 × 규칙), 기기 하나 계산은 O(그 기기에 걸린 규칙 + 결과 크기).

use ipnet::IpNet;
use mesh_proto::directory::{AccessTarget, DirectorySnapshot, EgressNodeDef, EgressRuleDef, Selector, ServiceHost};
use mesh_proto::policy::{CompiledPolicy, DeviceInfo, EgressGrant, EgressRoute, FilterRule, OnFailure, PortRange, Proto};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

/// 접근 규칙 하나를 풀어 둔 것.
pub(crate) struct AccessIx {
    pub id: String,
    /// 출발 기기(색인).
    pub sources: Vec<usize>,
    pub targets: Vec<TargetIx>,
}

/// 접근 규칙의 목적지 하나: 어느 기기(`host`)에 닿고, 그 기기에서 어떤 주소·포트로 들어가나.
pub(crate) struct TargetIx {
    pub host: usize,
    pub dst: Vec<IpNet>,
    pub proto: Proto,
    pub ports: Vec<PortRange>,
    /// true면 `host`는 서브넷 라우터이고 `dst`는 그 뒤의 주소다.
    pub via_router: bool,
}

/// 출구 규칙의 기기별 적용 결과(그림자 처리 뒤).
#[derive(Debug, Clone)]
pub(crate) struct RouteIx {
    pub rule: usize,
    pub prefixes: Vec<IpNet>,
    /// 쓸 수 있는 출구 노드(노드 정의 색인) 순서.
    pub via: Vec<usize>,
    /// 이 기기 자신이 출구라서 직접 나간다(경로를 내려보내지 않음).
    pub self_exit: bool,
    /// `via`에서 빠진 노드와 이유.
    pub dropped: Vec<(String, &'static str)>,
}

/// (rule_id, 목적지) → (출발 주소, snat).
type GrantMap = BTreeMap<(String, Vec<IpNet>), (BTreeSet<IpNet>, bool)>;
/// (적용되는 출구 규칙, 출구 노드라면 자기 색인).
type RouteKey = (Vec<usize>, Option<usize>);
/// (목적지, 프로토콜 번호, 포트 범위).
type FilterKey = (Vec<IpNet>, u8, Vec<(u16, u16)>);

pub struct Index {
    pub(crate) snap: Arc<DirectorySnapshot>,
    pub(crate) devices: Vec<DeviceInfo>,
    pub(crate) by_id: HashMap<String, usize>,
    pub(crate) active: Vec<bool>,
    pub(crate) access: Vec<AccessIx>,
    /// 기기 → 그 기기가 출발지인 접근 규칙.
    pub(crate) src_rules: Vec<Vec<usize>>,
    /// 기기 → (접근 규칙, 목적지 색인) 중 그 기기가 `host`인 것.
    pub(crate) dst_entries: Vec<Vec<(usize, usize)>>,
    /// 출구 규칙을 (priority, id) 순으로 정렬한 색인.
    pub(crate) rule_order: Vec<usize>,
    pub(crate) node_by_id: HashMap<String, usize>,
    /// 출구 노드 정의 → 기기 색인(등록 안 됐으면 None).
    pub(crate) node_device: Vec<Option<usize>>,
    /// 기기별 출구 경로(그림자 처리 뒤).
    pub(crate) routes: Vec<Arc<Vec<RouteIx>>>,
    /// 출구 노드 기기 → (rule_id, 목적지) → (출발 주소, snat).
    grants: Vec<GrantMap>,
    /// 출구 노드 기기 → 그 노드를 쓰는 기기.
    exit_clients: Vec<BTreeSet<usize>>,
}

impl Index {
    pub fn build(snap: Arc<DirectorySnapshot>, devices: Vec<DeviceInfo>) -> Self {
        let n = devices.len();
        let by_id: HashMap<String, usize> =
            devices.iter().enumerate().map(|(i, d)| (d.device_id.clone(), i)).collect();
        let active: Vec<bool> = devices
            .iter()
            .map(|d| match &d.user_sub {
                None => true,
                Some(sub) => snap.users.get(sub).map(|u| u.active).unwrap_or(false),
            })
            .collect();

        let mut ix = Index {
            snap: snap.clone(),
            devices,
            by_id,
            active,
            access: Vec::new(),
            src_rules: vec![Vec::new(); n],
            dst_entries: vec![Vec::new(); n],
            rule_order: Vec::new(),
            node_by_id: HashMap::new(),
            node_device: Vec::new(),
            routes: Vec::new(),
            grants: vec![BTreeMap::new(); n],
            exit_clients: vec![BTreeSet::new(); n],
        };
        ix.build_access();
        ix.build_egress();
        ix
    }

    pub fn device_index(&self, id: &str) -> Option<usize> {
        self.by_id.get(id).copied()
    }

    fn groups_of(&self, i: usize) -> &[String] {
        self.devices[i]
            .user_sub
            .as_ref()
            .and_then(|s| self.snap.users.get(s))
            .map(|u| u.groups.as_slice())
            .unwrap_or(&[])
    }

    pub(crate) fn selector_matches(&self, sel: &Selector, i: usize) -> bool {
        if !self.active[i] {
            return false;
        }
        let d = &self.devices[i];
        match sel {
            Selector::All => true,
            Selector::Group { id } => self.groups_of(i).iter().any(|g| g == id),
            Selector::Tag { tag } => d.tags.iter().any(|t| t == tag),
            Selector::Device { id } => &d.device_id == id,
            Selector::User { sub } => d.user_sub.as_deref() == Some(sub.as_str()),
        }
    }

    fn matching_devices(&self, sel: &Selector) -> Vec<usize> {
        match sel {
            Selector::Device { id } => {
                self.device_index(id).filter(|&i| self.selector_matches(sel, i)).into_iter().collect()
            }
            _ => (0..self.devices.len()).filter(|&i| self.selector_matches(sel, i)).collect(),
        }
    }

    /// 주소를 품는 서브넷 중 라우터가 있는 가장 긴 것의 라우터.
    fn router_for(&self, addr: IpAddr) -> Option<usize> {
        self.snap
            .subnets
            .iter()
            .filter(|s| s.cidr.contains(&addr) && s.router.is_some())
            .max_by_key(|s| s.cidr.prefix_len())
            .and_then(|s| self.device_index(s.router.as_deref()?))
            .filter(|&r| self.active[r])
    }

    fn build_access(&mut self) {
        let snap = self.snap.clone();
        for rule in snap.access.iter().filter(|r| r.enabled) {
            let mut sources: BTreeSet<usize> = BTreeSet::new();
            for sel in &rule.from {
                sources.extend(self.matching_devices(sel));
            }
            let mut targets = Vec::new();
            let plain = |host: usize, ix: &Index| TargetIx {
                host,
                dst: ix.devices[host].addresses.clone(),
                proto: rule.proto,
                ports: rule.ports.clone(),
                via_router: false,
            };
            for t in &rule.to {
                match t {
                    AccessTarget::Group { id } => {
                        for h in self.matching_devices(&Selector::Group { id: id.clone() }) {
                            targets.push(plain(h, self));
                        }
                    }
                    AccessTarget::Tag { tag } => {
                        for h in self.matching_devices(&Selector::Tag { tag: tag.clone() }) {
                            targets.push(plain(h, self));
                        }
                    }
                    AccessTarget::Device { id } => {
                        for h in self.matching_devices(&Selector::Device { id: id.clone() }) {
                            targets.push(plain(h, self));
                        }
                    }
                    AccessTarget::User { sub } => {
                        for h in self.matching_devices(&Selector::User { sub: sub.clone() }) {
                            targets.push(plain(h, self));
                        }
                    }
                    AccessTarget::Service { id } => {
                        let Some(svc) = snap.services.iter().find(|s| &s.id == id) else { continue };
                        let ports = match svc.proto {
                            Proto::Tcp | Proto::Udp => vec![PortRange::single(svc.port)],
                            _ => vec![],
                        };
                        match &svc.host {
                            ServiceHost::Device { id } => {
                                if let Some(h) = self.device_index(id).filter(|&h| self.active[h]) {
                                    targets.push(TargetIx {
                                        host: h,
                                        dst: self.devices[h].addresses.clone(),
                                        proto: svc.proto,
                                        ports,
                                        via_router: false,
                                    });
                                }
                            }
                            ServiceHost::Address { addr } => {
                                if let Some(r) = self.router_for(*addr) {
                                    targets.push(TargetIx {
                                        host: r,
                                        dst: vec![IpNet::from(*addr)],
                                        proto: svc.proto,
                                        ports,
                                        via_router: true,
                                    });
                                }
                            }
                        }
                    }
                    AccessTarget::Subnet { id } => {
                        for s in snap.subnets.iter().filter(|s| &s.id == id) {
                            self.push_subnet(&mut targets, s.cidr, s.router.as_deref(), rule.proto, &rule.ports);
                        }
                    }
                    AccessTarget::Site { id } => {
                        for s in snap.subnets.iter().filter(|s| &s.site_id == id) {
                            self.push_subnet(&mut targets, s.cidr, s.router.as_deref(), rule.proto, &rule.ports);
                        }
                    }
                }
            }
            let ai = self.access.len();
            for &s in &sources {
                self.src_rules[s].push(ai);
            }
            for (ti, t) in targets.iter().enumerate() {
                self.dst_entries[t.host].push((ai, ti));
            }
            self.access.push(AccessIx { id: rule.id.clone(), sources: sources.into_iter().collect(), targets });
        }
        self.build_auto_remote();
    }

    /// 같은 사용자의 활성 기기끼리 원격 접속 포트만 연다. 사용자마다 규칙 하나다.
    fn build_auto_remote(&mut self) {
        let mut owned: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, d) in self.devices.iter().enumerate().filter(|(i, _)| self.active[*i]) {
            if let Some(sub) = d.user_sub.as_deref() {
                owned.entry(sub).or_default().push(i);
            }
        }
        let mut rules = Vec::new();
        for sources in owned.into_values().filter(|v| v.len() > 1) {
            let targets: Vec<TargetIx> = sources
                .iter()
                .filter_map(|&host| {
                    let port = self.devices[host].remote_port.filter(|p| *p != 0)?;
                    let dst = self.devices[host].addresses.clone();
                    Some(TargetIx { host, dst, proto: Proto::Tcp, ports: vec![PortRange::single(port)], via_router: false })
                })
                .collect();
            if !targets.is_empty() {
                rules.push(AccessIx { id: mesh_proto::remote::AUTO_RULE.into(), sources, targets });
            }
        }
        rules.extend(self.super_admin_rule());
        for rule in rules {
            let ai = self.access.len();
            for &s in &rule.sources {
                self.src_rules[s].push(ai);
            }
            for (ti, t) in rule.targets.iter().enumerate() {
                self.dst_entries[t.host].push((ai, ti));
            }
            self.access.push(rule);
        }
    }

    /// 최고 관리자의 활성 기기에서 모든 활성 기기의 원격 접속 포트로. 로그인은 대상 기기가 따로 확인한다.
    fn super_admin_rule(&self) -> Option<AccessIx> {
        let active = || self.devices.iter().enumerate().filter(|(i, _)| self.active[*i]);
        let sources: Vec<usize> = active().filter(|(_, d)| d.super_admin && d.user_sub.is_some()).map(|(i, _)| i).collect();
        if sources.is_empty() {
            return None;
        }
        let targets = active()
            .map(|(host, d)| {
                let ports: BTreeSet<u16> = mesh_proto::remote::REMOTE_PORTS.into_iter().chain(d.remote_port.filter(|p| *p != 0)).collect();
                TargetIx { host, dst: d.addresses.clone(), proto: Proto::Tcp, ports: ports.into_iter().map(PortRange::single).collect(), via_router: false }
            })
            .collect();
        Some(AccessIx { id: mesh_proto::remote::ADMIN_RULE.into(), sources, targets })
    }

    fn push_subnet(&self, out: &mut Vec<TargetIx>, cidr: IpNet, router: Option<&str>, proto: Proto, ports: &[PortRange]) {
        if let Some(r) = router.and_then(|r| self.device_index(r)).filter(|&r| self.active[r]) {
            out.push(TargetIx { host: r, dst: vec![cidr], proto, ports: ports.to_vec(), via_router: true });
        }
    }

    fn build_egress(&mut self) {
        let snap = self.snap.clone();
        self.node_by_id = snap.egress_nodes.iter().enumerate().map(|(i, n)| (n.id.clone(), i)).collect();
        self.node_device = snap
            .egress_nodes
            .iter()
            .map(|n| self.device_index(&n.device).filter(|&d| self.active[d]))
            .collect();
        let mut order: Vec<usize> = (0..snap.egress_rules.len()).collect();
        order.sort_by(|&a, &b| {
            let (ra, rb) = (&snap.egress_rules[a], &snap.egress_rules[b]);
            ra.priority.cmp(&rb.priority).then_with(|| ra.id.cmp(&rb.id))
        });
        self.rule_order = order;

        // 같은 규칙 집합을 받는 기기는 결과도 같다. 출구 노드 기기만 자기 자신을 빼야 해서 따로 센다.
        let is_exit: BTreeSet<usize> = self.node_device.iter().flatten().copied().collect();
        let mut memo: HashMap<RouteKey, Arc<Vec<RouteIx>>> = HashMap::new();
        let mut routes = Vec::with_capacity(self.devices.len());
        for i in 0..self.devices.len() {
            let applied: Vec<usize> = self
                .rule_order
                .iter()
                .copied()
                .filter(|&r| {
                    let rule = &snap.egress_rules[r];
                    rule.enabled && rule.apply_to.iter().any(|s| self.selector_matches(s, i))
                })
                .collect();
            let key = (applied, is_exit.contains(&i).then_some(i));
            let r = memo
                .entry(key)
                .or_insert_with_key(|(applied, me)| Arc::new(self.effective_routes(applied, *me)))
                .clone();
            routes.push(r);
        }
        self.routes = routes;

        for i in 0..self.devices.len() {
            let routes = self.routes[i].clone();
            for r in routes.iter() {
                let rule = &snap.egress_rules[r.rule];
                for &node in &r.via {
                    let Some(nd) = self.node_device[node] else { continue };
                    let def = &snap.egress_nodes[node];
                    let e = self.grants[nd]
                        .entry((rule.id.clone(), r.prefixes.clone()))
                        .or_insert_with(|| (BTreeSet::new(), def.nat));
                    e.0.extend(self.devices[i].addresses.iter().copied());
                    self.exit_clients[nd].insert(i);
                }
            }
        }
    }

    /// 적용되는 규칙(이미 우선순위 순)에서 기기의 경로표를 만든다.
    /// 앞선 규칙의 접두사에 완전히 덮이는 뒤 규칙의 접두사는 버린다. WireGuard는 긴 접두사를
    /// 먼저 고르므로, 버리지 않으면 우선순위가 낮은 더 긴 접두사가 이겨 버린다.
    pub(crate) fn effective_routes(&self, applied: &[usize], me: Option<usize>) -> Vec<RouteIx> {
        let snap = &self.snap;
        let mut taken: Vec<(i32, IpNet)> = Vec::new();
        let mut out = Vec::new();
        for &r in applied {
            let rule = &snap.egress_rules[r];
            let prefixes: Vec<IpNet> = rule
                .matches
                .iter()
                .map(|p| p.trunc())
                .filter(|p| {
                    !taken.iter().any(|(prio, q)| (*prio < rule.priority && q.contains(p)) || q == p)
                })
                .collect();
            if prefixes.is_empty() {
                continue;
            }
            taken.extend(prefixes.iter().map(|p| (rule.priority, *p)));
            let (via, dropped, self_exit) = self.usable_via(rule, me);
            if self_exit {
                out.push(RouteIx { rule: r, prefixes, via: vec![], self_exit: true, dropped });
                continue;
            }
            if via.is_empty() && rule.on_failure == OnFailure::Direct {
                // 쓸 노드가 없고 장애 시 직접이면 경로가 없는 것과 같다.
                out.push(RouteIx { rule: r, prefixes, via, self_exit: true, dropped });
                continue;
            }
            out.push(RouteIx { rule: r, prefixes, via, self_exit: false, dropped });
        }
        out
    }

    /// 규칙의 `via` 중 쓸 수 있는 노드. 세 번째 값은 "자기 자신이 출구라 직접 나감".
    fn usable_via(&self, rule: &EgressRuleDef, me: Option<usize>) -> (Vec<usize>, Vec<(String, &'static str)>, bool) {
        let mut via = Vec::new();
        let mut dropped = Vec::new();
        let mut self_hit = false;
        for id in &rule.via {
            let Some(&node) = self.node_by_id.get(id) else {
                dropped.push((id.clone(), "정의되지 않은 출구 노드"));
                continue;
            };
            let def: &EgressNodeDef = &self.snap.egress_nodes[node];
            if !rule.matches.iter().all(|p| def.allowed_prefixes.iter().any(|a| a.contains(&p.trunc()))) {
                dropped.push((id.clone(), "출구 노드의 허용 범위 밖"));
                continue;
            }
            if me.is_some() && self.node_device[node] == me {
                self_hit = true;
                dropped.push((id.clone(), "이 기기 자신"));
                continue;
            }
            if via.contains(&node) {
                continue;
            }
            via.push(node);
        }
        // 자기 자신이 첫 출구면 다른 노드를 거칠 이유가 없다.
        let self_first = self_hit
            && rule.via.first().and_then(|id| self.node_by_id.get(id)).map(|&n| self.node_device[n] == me).unwrap_or(false);
        (via, dropped, self_first)
    }

    /// 출구 노드가 지금 살아 있나: 기기가 등록돼 있고 제어 연결이 살아 있음(`mesh-control`의 온라인 판정).
    pub(crate) fn node_online(&self, node: usize) -> bool {
        self.node_device[node].is_some_and(|d| self.devices[d].online)
    }

    /// 서버가 감지한 장애(출구 노드의 제어 연결 끊김)를 반영한 `via`.
    ///
    /// - 첫 노드가 살아 있으면 그대로 둔다. 나머지는 기기가 핸드셰이크 실패로 직접 넘길 때 쓴다.
    /// - `next`: 죽은 노드를 빼고 순서를 지킨다. 모두 죽으면 빈 목록(기기는 차단).
    /// - `block`: 빈 목록(기기는 차단).
    /// - `direct`: `None`(경로를 내려보내지 않는다).
    pub(crate) fn live_via(&self, on_failure: OnFailure, via: &[usize]) -> Option<Vec<usize>> {
        match via.first() {
            None => return Some(vec![]),
            Some(&first) if self.node_online(first) => return Some(via.to_vec()),
            _ => {}
        }
        match on_failure {
            OnFailure::Next => Some(via.iter().copied().filter(|&n| self.node_online(n)).collect()),
            OnFailure::Block => Some(vec![]),
            OnFailure::Direct => None,
        }
    }

    pub fn compile(&self, i: usize) -> CompiledPolicy {
        if !self.active[i] {
            return CompiledPolicy::default();
        }
        let me = &self.devices[i];
        let mut visible: BTreeSet<usize> = BTreeSet::new();
        let mut extra: BTreeMap<usize, BTreeSet<IpNet>> = BTreeMap::new();
        // 같은 (목적지, 프로토콜, 포트)는 출발지를 합쳐 규칙 하나로 낸다. Proto·PortRange는 Ord가 없어 키를 숫자로 만든다.
        let mut filter: BTreeMap<FilterKey, BTreeSet<IpNet>> = BTreeMap::new();

        // 출발지로서: 닿을 수 있는 기기와 라우터.
        for &a in &self.src_rules[i] {
            for t in &self.access[a].targets {
                if t.host == i {
                    continue;
                }
                visible.insert(t.host);
                if t.via_router {
                    extra.entry(t.host).or_default().extend(t.dst.iter().copied());
                }
            }
        }
        // 목적지로서: 들어오는 허용 규칙.
        for &(a, ti) in &self.dst_entries[i] {
            let rule = &self.access[a];
            let t = &rule.targets[ti];
            let mut dst = t.dst.clone();
            dst.sort();
            let mut ports: Vec<(u16, u16)> = t.ports.iter().map(|p| (p.first, p.last)).collect();
            ports.sort();
            ports.dedup();
            let mut any = false;
            let srcs: Vec<IpNet> = rule
                .sources
                .iter()
                .filter(|&&s| s != i)
                .flat_map(|&s| {
                    visible.insert(s);
                    any = true;
                    self.devices[s].addresses.iter().copied()
                })
                .collect();
            if any {
                filter.entry((dst, proto_key(t.proto), ports)).or_default().extend(srcs);
            }
        }

        // 출구 경로.
        let snap = &self.snap;
        let mut egress_routes = Vec::new();
        for r in self.routes[i].iter().filter(|r| !r.self_exit) {
            let rule = &snap.egress_rules[r.rule];
            for &n in &r.via {
                if let Some(d) = self.node_device[n] {
                    visible.insert(d);
                }
            }
            let Some(via) = self.live_via(rule.on_failure, &r.via) else {
                // 첫 노드가 죽었고 장애 시 직접: 경로를 내려보내지 않는다(원래 인터넷으로 나감).
                continue;
            };
            let via_devices: Vec<String> = via.iter().map(|&n| snap.egress_nodes[n].device.clone()).collect();
            if let Some(d) = via.first().and_then(|&n| self.node_device[n]) {
                extra.entry(d).or_default().extend(r.prefixes.iter().copied());
            }
            egress_routes.push(EgressRoute {
                rule_id: rule.id.clone(),
                priority: rule.priority,
                prefixes: r.prefixes.clone(),
                via: via_devices,
                on_failure: rule.on_failure,
                locked: true,
            });
        }

        // 출구 노드로서: 허용된 (출발, 목적지) 조합만.
        let egress_grants: Vec<EgressGrant> = self.grants[i]
            .iter()
            .map(|((rule_id, dst), (src, snat))| EgressGrant {
                rule_id: rule_id.clone(),
                src: src.iter().copied().filter(|a| !me.addresses.contains(a)).collect(),
                dst: dst.clone(),
                snat: *snat,
            })
            .filter(|g| !g.src.is_empty())
            .collect();
        visible.extend(self.exit_clients[i].iter().copied().filter(|&c| c != i));

        visible.remove(&i);
        let mut visible_peers: Vec<String> = visible.iter().map(|&v| self.devices[v].device_id.clone()).collect();
        visible_peers.sort();
        visible_peers.dedup();

        let mut extra_allowed_ips: Vec<(String, Vec<IpNet>)> = extra
            .into_iter()
            .filter(|(d, _)| *d != i)
            .map(|(d, p)| (self.devices[d].device_id.clone(), p.into_iter().collect()))
            .collect();
        extra_allowed_ips.sort();

        CompiledPolicy {
            visible_peers,
            packet_filter: filter
                .into_iter()
                .map(|((dst, proto, ports), src)| FilterRule {
                    src: src.into_iter().collect(),
                    dst,
                    proto: PROTOS[proto as usize],
                    ports: ports.into_iter().map(|(first, last)| PortRange { first, last }).collect(),
                })
                .collect(),
            egress_routes,
            egress_grants,
            extra_allowed_ips,
        }
    }
}

const PROTOS: [Proto; 4] = [Proto::Any, Proto::Tcp, Proto::Udp, Proto::Icmp];

fn proto_key(p: Proto) -> u8 {
    match p {
        Proto::Any => 0,
        Proto::Tcp => 1,
        Proto::Udp => 2,
        Proto::Icmp => 3,
    }
}
