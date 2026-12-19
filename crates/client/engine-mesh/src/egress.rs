//! 목적지별 출구 경로표. OS와 무관한 순수 계산이다.
//!
//! 입력: 서버가 내려준 [`EgressRoute`] 목록과 출구 후보 피어의 상태.
//! 출력: 서로 겹치지 않는 접두사 목록([`EgressPlan`]). 각 접두사에 동작(피어로 보냄/차단/직접)이 붙는다.
//!
//! 규칙
//! 1. 접두사마다 한 줄로 펼친 뒤 `priority` 오름차순, 같으면 긴 접두사, 같으면 서버가 준 순서로 줄 세운다.
//! 2. 0/0과 ::/0은 버린다(설계 결정: 모든 트래픽을 보내지 않는다).
//! 3. 첫 일치가 이긴다. 앞줄이 뒷줄을 완전히 덮으면 뒷줄은 없어지고, 앞줄이 뒷줄 안에 들어 있으면
//!    뒷줄에서 그 부분을 뺀다. 그래서 결과는 서로 겹치지 않고, OS의 최장 접두사 일치와 첫 일치가 같아진다.
//! 4. 출구 피어는 이 기기의 맵에 있고 살아 있을 때만 쓴다. `via`가 비어 있으면 차단한다(쓸 수 있는 출구 없음).
//!    첫 `via`를 못 쓰면 `on_failure`: block = 차단, next = 다음 쓸 수 있는 `via`(없으면 차단), direct = 직접.
//! 5. 서버(`mesh-policy`)는 출구 접두사를 `via[0]` 피어의 AllowedIPs에만 붙인다. 다른 피어로 넘길 때 그 피어에게서
//!    오는 응답을 받아들이는 일은 엔진이 이 표를 보고 한다([`EgressPlan::routes_via`]).

use ipnet::IpNet;
use mesh_proto::control::DeviceId;
use mesh_proto::policy::{EgressRoute, OnFailure};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "device_id", rename_all = "snake_case")]
pub enum EgressAction {
    /// 이 출구 피어로 보낸다(어댑터 경로 + 피어 선택).
    Via(DeviceId),
    /// 버린다(블랙홀 경로 + 방화벽 차단).
    Block,
    /// 원래 인터넷으로 직접 보낸다(경로를 설치하지 않는다).
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EgressEntry {
    pub prefix: IpNet,
    pub rule_id: String,
    pub priority: i32,
    pub action: EgressAction,
    /// 첫 `via`가 아닌 동작이면 true(장애 처리 중).
    pub degraded: bool,
}

/// 출구 후보 피어의 상태(기기 ID → 살아 있음). 맵에 없는 기기는 죽은 것으로 본다.
pub type ExitPeers = BTreeMap<DeviceId, bool>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EgressPlan {
    /// 서로 겹치지 않는다. 우선순위 순서.
    pub entries: Vec<EgressEntry>,
}

impl EgressPlan {
    pub fn compute(routes: &[EgressRoute], peers: &ExitPeers) -> EgressPlan {
        struct Line<'a> {
            prefix: IpNet,
            order: usize,
            route: &'a EgressRoute,
        }
        let mut lines: Vec<Line> = vec![];
        for (order, r) in routes.iter().enumerate() {
            for p in &r.prefixes {
                let prefix = p.trunc();
                if prefix.prefix_len() == 0 {
                    tracing::warn!(rule = %r.rule_id, %prefix, "기본 경로 출구 규칙은 무시합니다");
                    continue;
                }
                lines.push(Line { prefix, order, route: r });
            }
        }
        lines.sort_by(|a, b| {
            a.route
                .priority
                .cmp(&b.route.priority)
                .then(b.prefix.prefix_len().cmp(&a.prefix.prefix_len()))
                .then(a.order.cmp(&b.order))
        });

        let mut taken: Vec<IpNet> = vec![];
        let mut entries = vec![];
        for l in lines {
            if taken.iter().any(|t| t.contains(&l.prefix)) {
                continue; // 앞줄에 완전히 가려짐
            }
            let holes: Vec<IpNet> = taken.iter().copied().filter(|t| l.prefix.contains(t)).collect();
            let (action, degraded) = resolve(l.route, peers);
            for piece in subtract(l.prefix, &holes) {
                entries.push(EgressEntry {
                    prefix: piece,
                    rule_id: l.route.rule_id.clone(),
                    priority: l.route.priority,
                    action: action.clone(),
                    degraded,
                });
            }
            taken.push(l.prefix);
        }
        EgressPlan { entries }
    }

    /// 이 주소에 맞는 줄(겹치지 않으므로 많아야 하나).
    pub fn lookup(&self, ip: IpAddr) -> Option<&EgressEntry> {
        self.entries.iter().find(|e| e.prefix.contains(&ip))
    }

    /// 이 주소를 지금 이 피어로 내보내는가(그 피어에게서 오는 응답의 출발지 검사에 쓴다).
    pub fn routes_via(&self, device_id: &str, ip: IpAddr) -> bool {
        self.lookup(ip).is_some_and(|e| matches!(&e.action, EgressAction::Via(id) if id == device_id))
    }

    /// 출구 후보로 이름이 오른 기기(상태를 지켜볼 대상).
    pub fn candidates(routes: &[EgressRoute]) -> Vec<DeviceId> {
        let mut v: Vec<DeviceId> = routes.iter().flat_map(|r| r.via.iter().cloned()).collect();
        v.sort();
        v.dedup();
        v
    }
}

fn resolve(r: &EgressRoute, peers: &ExitPeers) -> (EgressAction, bool) {
    let usable = |id: &DeviceId| peers.get(id).copied().unwrap_or(false);
    match r.via.first() {
        None => return (EgressAction::Block, false),
        Some(first) if usable(first) => return (EgressAction::Via(first.clone()), false),
        _ => {}
    }
    let action = match r.on_failure {
        OnFailure::Block => EgressAction::Block,
        OnFailure::Direct => EgressAction::Direct,
        OnFailure::Next => match r.via.iter().skip(1).find(|id| usable(id)) {
            Some(id) => EgressAction::Via(id.clone()),
            None => EgressAction::Block,
        },
    };
    (action, true)
}

/// `p`에서 `holes`(모두 `p` 안에 있음)를 뺀 나머지를 CIDR 조각으로.
pub fn subtract(p: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    let relevant: Vec<IpNet> = holes.iter().copied().filter(|h| p.contains(h) || h.contains(&p)).collect();
    if relevant.is_empty() {
        return vec![p];
    }
    if relevant.iter().any(|h| h.contains(&p)) {
        return vec![];
    }
    let Ok(halves) = p.subnets(p.prefix_len() + 1) else {
        return vec![];
    };
    halves.flat_map(|half| subtract(half, &relevant)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn route(id: &str, prio: i32, prefixes: &[&str], via: &[&str], f: OnFailure) -> EgressRoute {
        EgressRoute {
            rule_id: id.into(),
            priority: prio,
            prefixes: prefixes.iter().map(|p| net(p)).collect(),
            via: via.iter().map(|v| v.to_string()).collect(),
            on_failure: f,
            locked: true,
        }
    }


    /// 설계 3.5 예시 표.
    fn example() -> Vec<EgressRoute> {
        vec![
            route("office", 20, &["10.20.0.0/16"], &["office-router", "office-router2"], OnFailure::Next),
            route("customer", 10, &["203.0.113.0/24"], &["exit-gw"], OnFailure::Block),
            route("nas", 30, &["198.51.100.10/32"], &["home-nas"], OnFailure::Block),
        ]
    }

    fn all_up() -> ExitPeers {
        ["exit-gw", "office-router", "office-router2", "home-nas"].iter().map(|id| (id.to_string(), true)).collect()
    }

    fn act(plan: &EgressPlan, ip: &str) -> Option<EgressAction> {
        plan.lookup(ip.parse().unwrap()).map(|e| e.action.clone())
    }

    #[test]
    fn example_table_all_up() {
        let plan = EgressPlan::compute(&example(), &all_up());
        let ids: Vec<&str> = plan.entries.iter().map(|e| e.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["customer", "office", "nas"], "priority 오름차순");
        assert_eq!(act(&plan, "203.0.113.7"), Some(EgressAction::Via("exit-gw".into())));
        assert_eq!(act(&plan, "10.20.3.4"), Some(EgressAction::Via("office-router".into())));
        assert_eq!(act(&plan, "198.51.100.10"), Some(EgressAction::Via("home-nas".into())));
        assert_eq!(act(&plan, "8.8.8.8"), None, "그 외는 직접(경로 없음)");
        assert!(plan.entries.iter().all(|e| !e.degraded));
    }

    #[test]
    fn failure_block() {
        let mut peers = all_up();
        *peers.get_mut("exit-gw").unwrap() = false;
        let plan = EgressPlan::compute(&example(), &peers);
        let e = plan.lookup("203.0.113.7".parse().unwrap()).unwrap();
        assert_eq!((e.action.clone(), e.degraded), (EgressAction::Block, true));
    }

    #[test]
    fn failure_next_then_block() {
        let mut peers = all_up();
        *peers.get_mut("office-router").unwrap() = false;
        let plan = EgressPlan::compute(&example(), &peers);
        assert_eq!(act(&plan, "10.20.0.1"), Some(EgressAction::Via("office-router2".into())));
        *peers.get_mut("office-router2").unwrap() = false;
        let plan = EgressPlan::compute(&example(), &peers);
        assert_eq!(act(&plan, "10.20.0.1"), Some(EgressAction::Block), "next가 모두 죽으면 차단");
    }

    #[test]
    fn failure_direct() {
        let routes = vec![route("r", 10, &["192.0.2.0/24"], &["gw"], OnFailure::Direct)];
        let plan = EgressPlan::compute(&routes, &BTreeMap::from([("gw".into(), false)]));
        assert_eq!(act(&plan, "192.0.2.1"), Some(EgressAction::Direct));
        // 피어가 맵에 아예 없어도 장애로 본다
        let plan = EgressPlan::compute(&routes, &BTreeMap::new());
        assert_eq!(act(&plan, "192.0.2.1"), Some(EgressAction::Direct));
    }

    #[test]
    fn empty_via_blocks_even_with_direct() {
        // 서버는 쓸 수 있는 출구가 없으면 via를 비워 보낸다 → 차단.
        let routes = vec![route("r", 10, &["203.0.113.0/24"], &[], OnFailure::Direct)];
        let plan = EgressPlan::compute(&routes, &BTreeMap::new());
        assert_eq!(act(&plan, "203.0.113.1"), Some(EgressAction::Block));
    }

    #[test]
    fn routes_via_tracks_current_exit() {
        let mut peers = all_up();
        let plan = EgressPlan::compute(&example(), &peers);
        assert!(plan.routes_via("office-router", "10.20.1.1".parse().unwrap()));
        assert!(!plan.routes_via("office-router2", "10.20.1.1".parse().unwrap()));
        *peers.get_mut("office-router").unwrap() = false;
        let plan = EgressPlan::compute(&example(), &peers);
        assert!(plan.routes_via("office-router2", "10.20.1.1".parse().unwrap()), "넘긴 피어의 응답을 받아들인다");
        assert!(!plan.routes_via("office-router2", "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn default_routes_are_never_installed() {
        let routes = vec![route("all", 1, &["0.0.0.0/0", "::/0", "10.0.0.0/8"], &["gw"], OnFailure::Block)];
        let plan = EgressPlan::compute(&routes, &BTreeMap::from([("gw".into(), true)]));
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.entries[0].prefix, net("10.0.0.0/8"));
    }

    #[test]
    fn same_priority_longer_prefix_wins() {
        let routes = vec![
            route("wide", 10, &["10.0.0.0/8"], &["a"], OnFailure::Block),
            route("narrow", 10, &["10.1.0.0/16"], &["b"], OnFailure::Block),
        ];
        let peers = BTreeMap::from([("a".into(), true), ("b".into(), true)]);
        let plan = EgressPlan::compute(&routes, &peers);
        assert_eq!(act(&plan, "10.1.2.3"), Some(EgressAction::Via("b".into())));
        assert_eq!(act(&plan, "10.2.0.1"), Some(EgressAction::Via("a".into())));
        assert_disjoint(&plan);
    }

    #[test]
    fn higher_priority_wide_rule_shadows_narrow_one() {
        let routes = vec![
            route("narrow", 20, &["10.1.0.0/16"], &["b"], OnFailure::Block),
            route("wide", 10, &["10.0.0.0/8"], &["a"], OnFailure::Block),
        ];
        let peers = BTreeMap::from([("a".into(), true), ("b".into(), true)]);
        let plan = EgressPlan::compute(&routes, &peers);
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(act(&plan, "10.1.2.3"), Some(EgressAction::Via("a".into())));
    }

    #[test]
    fn earlier_direct_hole_is_cut_out_of_later_route() {
        // 앞줄 direct(10.1/16)가 뒷줄(10/8) 안에 있으면 뒷줄에서 그 부분을 빼야
        // OS 최장 일치가 10.1.x를 어댑터로 보내지 않는다.
        let routes = vec![
            route("hole", 10, &["10.1.0.0/16"], &["dead"], OnFailure::Direct),
            route("wide", 20, &["10.0.0.0/8"], &["a"], OnFailure::Block),
        ];
        let peers = BTreeMap::from([("a".into(), true)]);
        let plan = EgressPlan::compute(&routes, &peers);
        assert_eq!(act(&plan, "10.1.2.3"), Some(EgressAction::Direct));
        assert_eq!(act(&plan, "10.2.0.1"), Some(EgressAction::Via("a".into())));
        assert_eq!(act(&plan, "10.255.0.1"), Some(EgressAction::Via("a".into())));
        assert_disjoint(&plan);
        assert_eq!(plan.entries.len(), 1 + 8, "/8 - /16 = /9..=/16 여덟 조각");
    }

    fn assert_disjoint(plan: &EgressPlan) {
        for (i, a) in plan.entries.iter().enumerate() {
            for b in &plan.entries[i + 1..] {
                assert!(!a.prefix.contains(&b.prefix) && !b.prefix.contains(&a.prefix), "{} / {}", a.prefix, b.prefix);
            }
        }
    }

    #[test]
    fn subtract_basics() {
        assert_eq!(subtract(net("10.0.0.0/30"), &[]), vec![net("10.0.0.0/30")]);
        assert_eq!(subtract(net("10.0.0.0/30"), &[net("10.0.0.0/30")]), Vec::<IpNet>::new());
        assert_eq!(subtract(net("10.0.0.0/30"), &[net("10.0.0.1/32")]), vec![net("10.0.0.0/32"), net("10.0.0.2/31")]);
    }
}
