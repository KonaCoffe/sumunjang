//! 같은 사용자의 기기끼리 원격 접속 포트만 자동으로 열린다.

use mesh_policy::{Engine, PolicyService};
use mesh_proto::control::Os;
use mesh_proto::directory::{DirectorySnapshot, PolicyEngine, SnapshotSource, UserMembership};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{CompiledPolicy, DeviceInfo, PolicyProvider, PortRange, Proto};
use std::sync::Arc;

struct Fixed(Arc<DirectorySnapshot>);
impl SnapshotSource for Fixed {
    fn snapshot(&self) -> Arc<DirectorySnapshot> {
        self.0.clone()
    }
}

fn dev(n: u8, user: Option<&str>, port: Option<u16>) -> DeviceInfo {
    DeviceInfo {
        device_id: format!("d{n}"),
        name: format!("d{n}"),
        node_key: NodeKey([n; 32]),
        addresses: vec![format!("100.64.0.{n}/32").parse().unwrap()],
        os: Os::Windows,
        user_sub: user.map(Into::into),
        user_groups: vec![],
        tags: vec![],
        online: true,
        remote_port: port,
        super_admin: false,
    }
}

fn snapshot() -> DirectorySnapshot {
    let mut s = DirectorySnapshot::default();
    s.users.insert("alice".into(), UserMembership { active: true, groups: vec![] });
    s.users.insert("bob".into(), UserMembership { active: true, groups: vec![] });
    s.users.insert("gone".into(), UserMembership { active: false, groups: vec![] });
    s
}

fn compile(devices: &[DeviceInfo]) -> Vec<CompiledPolicy> {
    Engine.compile_all(&snapshot(), devices)
}

#[test]
fn only_the_reported_port_opens_between_own_devices() {
    let devices = [dev(1, Some("alice"), None), dev(2, Some("alice"), Some(2222)), dev(3, Some("bob"), Some(22)), dev(4, None, Some(22))];
    let c = compile(&devices);
    assert_eq!(c[1].packet_filter.len(), 1);
    let r = &c[1].packet_filter[0];
    assert_eq!((r.proto, r.ports.as_slice()), (Proto::Tcp, &[PortRange::single(2222)][..]));
    assert_eq!((&r.src, &r.dst), (&devices[0].addresses, &devices[1].addresses));
    assert!(c[0].visible_peers == ["d2"] && c[1].visible_peers == ["d1"]);
    assert!(c[0].packet_filter.is_empty(), "반대 방향은 열리지 않는다");
    assert!(c[2].packet_filter.is_empty() && c[2].visible_peers.is_empty(), "장비가 하나뿐인 사용자");
    assert!(c[3].packet_filter.is_empty() && c[3].visible_peers.is_empty(), "사용자가 없는 태그 장비");
}

#[test]
fn inactive_and_unknown_users_get_nothing() {
    for user in ["gone", "nobody"] {
        let c = compile(&[dev(1, Some(user), Some(22)), dev(2, Some(user), Some(22))]);
        assert!(c.iter().all(|p| *p == CompiledPolicy::default()), "{user}");
    }
}

#[test]
fn a_changed_port_is_not_served_from_the_cache() {
    let p = PolicyService::new(Fixed(Arc::new(snapshot())));
    let mut devices = vec![dev(1, Some("alice"), None), dev(2, Some("alice"), None)];
    assert!(p.compile_for(&devices[1], &devices).packet_filter.is_empty());
    devices[1].remote_port = Some(22);
    assert_eq!(p.compile_for(&devices[1], &devices).packet_filter[0].ports, [PortRange::single(22)]);
    devices[1].remote_port = Some(2222);
    assert_eq!(p.compile_for(&devices[1], &devices).packet_filter[0].ports, [PortRange::single(2222)]);
}

#[test]
fn super_admins_reach_only_remote_ports_of_every_device() {
    let mut devices = vec![dev(1, Some("alice"), None), dev(2, Some("bob"), Some(2222)), dev(3, None, None), dev(4, Some("gone"), None)];
    devices[2].tags = vec!["tag:server".into()];
    assert!(compile(&devices)[1].packet_filter.is_empty());
    devices[0].super_admin = true;
    let c = compile(&devices);
    let ports = |i: usize| c[i].packet_filter.iter().map(|r| (r.src.clone(), r.proto, r.ports.clone())).collect::<Vec<_>>();
    let open = |p: &[u16]| vec![(devices[0].addresses.clone(), Proto::Tcp, p.iter().map(|p| PortRange::single(*p)).collect::<Vec<_>>())];
    assert_eq!(ports(1), open(&[22, 2222, 3389, 5900]));
    assert_eq!(ports(2), open(&[22, 3389, 5900]), "태그 기기도 들어간다");
    assert!(c[0].packet_filter.is_empty(), "관리자 기기로 들어오는 길은 열리지 않는다");
    assert!(c[3].packet_filter.is_empty(), "비활성 사용자의 기기는 빠진다");
    // 비활성 최고 관리자는 아무 데도 닿지 못한다.
    devices[0].user_sub = Some("gone".into());
    assert!(compile(&devices).iter().all(|p| p.packet_filter.is_empty()));
}

#[test]
fn losing_the_role_is_not_served_from_the_cache() {
    let p = PolicyService::new(Fixed(Arc::new(snapshot())));
    let mut devices = vec![dev(1, Some("alice"), None), dev(2, Some("bob"), None)];
    devices[0].super_admin = true;
    assert_eq!(p.compile_for(&devices[1], &devices).packet_filter.len(), 1);
    devices[0].super_admin = false;
    assert!(p.compile_for(&devices[1], &devices).packet_filter.is_empty());
}
