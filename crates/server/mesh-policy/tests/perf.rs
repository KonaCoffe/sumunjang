//! 기기 1천 대, 규칙 200개(출구 150 + 접근 50)에서 전체 재계산 시간.
//! 측정: `cargo test -p mesh-policy --release --test perf -- --ignored --nocapture`

use ipnet::{IpNet, Ipv4Net};
use mesh_policy::Index;
use mesh_proto::control::Os;
use mesh_proto::directory::*;
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::*;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

const DEVICES: usize = 1000;
const EXITS: usize = 10;
const GROUPS: usize = 20;
const EGRESS_RULES: usize = 150;
const ACCESS_RULES: usize = 50;

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpNet {
    IpNet::V4(Ipv4Net::new(Ipv4Addr::new(a, b, c, d), len).unwrap())
}

fn world() -> (DirectorySnapshot, Vec<DeviceInfo>) {
    let mut snap = DirectorySnapshot { generation: 1, ..Default::default() };
    let mut devices = Vec::new();
    for i in 0..DEVICES {
        let exit = i < EXITS;
        let user = format!("u{}", i % 400);
        if !exit {
            snap.users.entry(user.clone()).or_insert(UserMembership {
                active: i % 97 != 0,
                groups: vec![format!("g{}", i % GROUPS), format!("g{}", (i / 7) % GROUPS)],
            });
        }
        devices.push(DeviceInfo {
            device_id: format!("d{i}"),
            name: format!("d{i}"),
            node_key: NodeKey([(i % 251) as u8; 32]),
            addresses: vec![v4(100, 64, (i / 250) as u8, (i % 250) as u8 + 1, 32)],
            os: Os::Windows,
            user_sub: (!exit).then_some(user),
            user_groups: vec![],
            tags: if exit { vec!["tag:exit".into()] } else if i % 10 == 0 { vec!["tag:server".into()] } else { vec![] },
            online: true,
            remote_port: None,
            super_admin: false,
        });
    }
    for n in 0..EXITS {
        snap.egress_nodes.push(EgressNodeDef {
            id: format!("n{n}"),
            device: format!("d{n}"),
            nat: true,
            allowed_prefixes: vec![v4(10, 0, 0, 0, 8), v4(203, 0, 0, 0, 8)],
            description: String::new(),
        });
    }
    for r in 0..EGRESS_RULES {
        let apply_to = match r % 3 {
            0 => vec![Selector::All],
            1 => vec![Selector::Group { id: format!("g{}", r % GROUPS) }],
            _ => vec![Selector::Group { id: format!("g{}", r % GROUPS) }, Selector::Tag { tag: "tag:server".into() }],
        };
        snap.egress_rules.push(EgressRuleDef {
            id: format!("e{r:03}"),
            priority: (r % 15) as i32 * 10,
            matches: vec![v4(10, (r % 200) as u8, 0, 0, 16), v4(203, (r % 50) as u8, (r % 200) as u8, 0, 24)],
            via: vec![format!("n{}", r % EXITS), format!("n{}", (r + 1) % EXITS)],
            apply_to,
            on_failure: if r % 2 == 0 { OnFailure::Next } else { OnFailure::Block },
            enabled: r % 17 != 0,
            description: String::new(),
        });
    }
    for a in 0..ACCESS_RULES {
        snap.access.push(AccessDef {
            id: format!("a{a:02}"),
            from: vec![Selector::Group { id: format!("g{}", a % GROUPS) }],
            to: vec![match a % 3 {
                0 => AccessTarget::Tag { tag: "tag:server".into() },
                1 => AccessTarget::Group { id: format!("g{}", (a + 3) % GROUPS) },
                _ => AccessTarget::Device { id: format!("d{}", 100 + a) },
            }],
            proto: Proto::Tcp,
            ports: vec![PortRange::single(22), PortRange::single(443)],
            enabled: true,
            description: String::new(),
        });
    }
    (snap, devices)
}

#[test]
#[ignore = "성능 측정. --release --ignored로 돌린다"]
fn full_recompute_1000_devices_200_rules() {
    let (snap, devices) = world();
    let snap = Arc::new(snap);
    let mut best = f64::MAX;
    let mut sizes = (0usize, 0usize, 0usize);
    for _ in 0..5 {
        let t = Instant::now();
        let ix = Index::build(snap.clone(), devices.clone());
        let built = t.elapsed();
        let mut filters = 0;
        let mut routes = 0;
        let mut peers = 0;
        for i in 0..devices.len() {
            let p = ix.compile(i);
            filters += p.packet_filter.iter().map(|f| f.src.len()).sum::<usize>();
            routes += p.egress_routes.len();
            peers += p.visible_peers.len();
        }
        let total = t.elapsed().as_secs_f64() * 1000.0;
        println!("색인 {:.1}ms, 전체(색인+1000대 계산) {total:.1}ms", built.as_secs_f64() * 1000.0);
        best = best.min(total);
        sizes = (filters, routes, peers);
    }
    println!(
        "최소 {best:.1}ms · 기기 {DEVICES} · 출구 규칙 {EGRESS_RULES} · 접근 규칙 {ACCESS_RULES} · 필터 출발 주소 합 {} · 경로 합 {} · 피어 합 {}",
        sizes.0, sizes.1, sizes.2
    );
}
