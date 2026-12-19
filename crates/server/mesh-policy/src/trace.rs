//! 경로 시뮬레이터: (기기, 목적지 IP) → 거치는 규칙, 선택된 출구, 장애 시 대체 순서와 이유.
//!
//! 기기에 내려보내는 경로표([`Index::compile`])와 같은 색인을 읽으므로 두 결과가 어긋나지 않는다.

use crate::index::Index;
use ipnet::IpNet;
use mesh_proto::directory::{FallbackStep, MeshReach, RouteDecision, RouteTrace, TraceOutcome, TraceRule};
use mesh_proto::policy::OnFailure;
use std::net::IpAddr;

impl Index {
    pub fn trace(&self, device_id: &str, dst: IpAddr) -> Option<RouteTrace> {
        let i = self.device_index(device_id)?;
        let snap = &self.snap;
        let mesh = self.mesh_reach(i, dst);

        if !self.active[i] {
            return Some(RouteTrace {
                device_id: device_id.into(),
                dst,
                generation: snap.generation,
                rules: vec![],
                decision: RouteDecision::Blocked {
                    rule_id: String::new(),
                    reason: "비활성 또는 등록되지 않은 사용자의 기기라 정책을 받지 못함".into(),
                },
                fallback: vec![],
                mesh: None,
            });
        }

        // 목적지와 맞는 규칙을 기기와 같은 순서(우선순위, 긴 접두사)로 줄 세운다.
        let mut cands: Vec<(usize, IpNet)> = self
            .rule_order
            .iter()
            .filter_map(|&r| {
                let rule = &snap.egress_rules[r];
                let best = rule.matches.iter().map(|p| p.trunc()).filter(|p| p.contains(&dst)).max_by_key(|p| p.prefix_len())?;
                Some((r, best))
            })
            .collect();
        cands.sort_by(|(a, pa), (b, pb)| {
            let (ra, rb) = (&snap.egress_rules[*a], &snap.egress_rules[*b]);
            ra.priority
                .cmp(&rb.priority)
                .then(pb.prefix_len().cmp(&pa.prefix_len()))
                .then_with(|| ra.id.cmp(&rb.id))
        });

        let routes = &self.routes[i];
        let mut rules = Vec::new();
        let mut winner: Option<(usize, String)> = None;
        for (r, prefix) in cands {
            let rule = &snap.egress_rules[r];
            let (outcome, reason) = if let Some((_, wid)) = &winner {
                (TraceOutcome::Lost, format!("규칙 {wid}이(가) 먼저 맞음"))
            } else if !rule.enabled {
                (TraceOutcome::Disabled, "꺼진 규칙".to_string())
            } else if !rule.apply_to.iter().any(|s| self.selector_matches(s, i)) {
                (TraceOutcome::NotApplied, "이 기기(사용자 그룹, 태그)에 적용되지 않음".to_string())
            } else {
                match routes.iter().position(|ri| ri.rule == r && ri.prefixes.iter().any(|p| p.contains(&dst))) {
                    Some(pos) => {
                        winner = Some((pos, rule.id.clone()));
                        (TraceOutcome::Selected, format!("우선순위 {} · {prefix} 일치", rule.priority))
                    }
                    None => (TraceOutcome::Lost, "더 앞선 규칙의 접두사에 덮임".to_string()),
                }
            };
            rules.push(TraceRule { rule_id: rule.id.clone(), priority: rule.priority, matched_prefix: prefix, outcome, reason });
        }

        let mut fallback = Vec::new();
        let decision = match winner {
            None => match &mesh {
                Some(m) if m.allowed => RouteDecision::Mesh { reason: m.reason.clone() },
                _ => RouteDecision::Direct { reason: "맞는 출구 규칙이 없어 원래 인터넷으로 나감".into() },
            },
            Some((pos, _)) => {
                let ri = &routes[pos];
                let rule = &snap.egress_rules[ri.rule];
                for (name, why) in &ri.dropped {
                    if let Some(rule_pos) = rules.iter().position(|t| t.rule_id == rule.id) {
                        rules[rule_pos].reason.push_str(&format!(" · {name} 제외({why})"));
                    }
                }
                if ri.self_exit {
                    if ri.via.is_empty() && !ri.dropped.iter().any(|(_, w)| *w == "이 기기 자신") {
                        if let Some(t) = rules.iter_mut().find(|t| t.rule_id == rule.id) {
                            t.outcome = TraceOutcome::NoUsableNode;
                        }
                        RouteDecision::Direct { reason: format!("규칙 {}: 쓸 수 있는 출구 노드가 없고 장애 시 직접", rule.id) }
                    } else {
                        RouteDecision::Direct { reason: format!("규칙 {}: 이 기기가 출구 노드라 직접 나감", rule.id) }
                    }
                } else {
                    let n = ri.via.len();
                    for (k, &node) in ri.via.iter().enumerate() {
                        let def = &snap.egress_nodes[node];
                        let dev = self.node_device[node];
                        let on_down = match rule.on_failure {
                            OnFailure::Next if k + 1 < n => {
                                format!("다음 노드 {}(으)로 넘김", snap.egress_nodes[ri.via[k + 1]].id)
                            }
                            OnFailure::Next => "남은 노드가 없어 차단".into(),
                            OnFailure::Block => "차단".into(),
                            OnFailure::Direct => "원래 인터넷으로 직접 나감".into(),
                        };
                        fallback.push(FallbackStep {
                            node_id: def.id.clone(),
                            device_id: Some(def.device.clone()),
                            online: dev.map(|d| self.devices[d].online).unwrap_or(false),
                            on_down,
                        });
                        if rule.on_failure != OnFailure::Next {
                            break;
                        }
                    }
                    self.decide(ri.rule, &ri.via)
                }
            }
        };

        Some(RouteTrace { device_id: device_id.into(), dst, generation: snap.generation, rules, decision, fallback, mesh })
    }

    /// 지금 온라인 상태로 결정한다.
    fn decide(&self, rule: usize, via: &[usize]) -> RouteDecision {
        let snap = &self.snap;
        let rule = &snap.egress_rules[rule];
        let online = |node: usize| self.node_device[node].map(|d| self.devices[d].online).unwrap_or(false);
        let via_to = |node: usize, reason: String| {
            let def = &snap.egress_nodes[node];
            RouteDecision::Via {
                rule_id: rule.id.clone(),
                node_id: def.id.clone(),
                device_id: def.device.clone(),
                snat: def.nat,
                reason,
            }
        };
        let Some(&first) = via.first() else {
            return RouteDecision::Blocked { rule_id: rule.id.clone(), reason: "쓸 수 있는 출구 노드가 없음".into() };
        };
        if online(first) {
            return via_to(first, format!("{} 정상", snap.egress_nodes[first].id));
        }
        let first_id = &snap.egress_nodes[first].id;
        match rule.on_failure {
            OnFailure::Block => {
                RouteDecision::Blocked { rule_id: rule.id.clone(), reason: format!("{first_id} 장애, 장애 시 차단") }
            }
            OnFailure::Direct => RouteDecision::Direct { reason: format!("{first_id} 장애, 장애 시 직접") },
            OnFailure::Next => match via.iter().skip(1).find(|&&n| online(n)) {
                Some(&n) => via_to(n, format!("{first_id} 장애, 다음 노드 {}(으)로 넘김", snap.egress_nodes[n].id)),
                None => RouteDecision::Blocked { rule_id: rule.id.clone(), reason: "모든 출구 노드 장애".into() },
            },
        }
    }

    /// 목적지가 메시 기기 주소이거나 접근 규칙으로 닿는 서브넷인지.
    fn mesh_reach(&self, i: usize, dst: IpAddr) -> Option<MeshReach> {
        if let Some(peer) = self.devices.iter().position(|d| d.addresses.iter().any(|a| a.contains(&dst))) {
            let allowed = peer == i
                || self.src_rules[i].iter().any(|&a| {
                    self.access[a].targets.iter().any(|t| t.host == peer && t.dst.iter().any(|p| p.contains(&dst)))
                });
            let rule = self.allowing_rule(i, peer, dst);
            return Some(MeshReach {
                peer: self.devices[peer].device_id.clone(),
                allowed,
                reason: match (allowed, rule) {
                    (true, Some(r)) => format!("접근 규칙 {r}으로 허용"),
                    (true, None) => "자기 자신".into(),
                    (false, _) => "허용하는 접근 규칙이 없음(기본 거부)".into(),
                },
            });
        }
        // 서브넷 라우터 경로.
        let mut best: Option<(u8, usize, String)> = None;
        for &a in &self.src_rules[i] {
            for t in self.access[a].targets.iter().filter(|t| t.via_router && t.host != i) {
                for p in t.dst.iter().filter(|p| p.contains(&dst)) {
                    if best.as_ref().map(|(l, _, _)| p.prefix_len() > *l).unwrap_or(true) {
                        best = Some((p.prefix_len(), t.host, self.access[a].id.clone()));
                    }
                }
            }
        }
        best.map(|(_, router, rule)| MeshReach {
            peer: self.devices[router].device_id.clone(),
            allowed: true,
            reason: format!("접근 규칙 {rule}으로 서브넷 라우터 {}를 거침", self.devices[router].name),
        })
    }

    fn allowing_rule(&self, i: usize, peer: usize, dst: IpAddr) -> Option<String> {
        self.src_rules[i].iter().find_map(|&a| {
            self.access[a]
                .targets
                .iter()
                .any(|t| t.host == peer && t.dst.iter().any(|p| p.contains(&dst)))
                .then(|| self.access[a].id.clone())
        })
    }
}
