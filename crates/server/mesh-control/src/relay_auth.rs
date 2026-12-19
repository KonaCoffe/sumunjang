//! `mesh-relay`가 쓰는 인증·전달 허용 판단을 제어 서버 상태로 제공한다.
//!
//! 조립: `Relay::new(control.clone() as Arc<dyn RelayAuth>, cfg)`.

use crate::control::Control;
use mesh_proto::keys::NodeKey;
use mesh_relay::RelayAuth;

impl RelayAuth for Control {
    /// 기기 토큰이 유효하고, 그 기기의 현재 노드 키가 ClientHello의 키와 같아야 한다.
    fn authenticate(&self, node_key: &NodeKey, device_token: &str) -> bool {
        match self.authenticate_device(device_token) {
            Ok(id) => self.node_key_of(&id).as_ref() == Some(node_key),
            Err(_) => false,
        }
    }

    /// 두 기기가 모두 활성이고 정책상 `dst`가 `src`의 피어일 때만 허용한다(기본 거부).
    fn can_send(&self, src: &NodeKey, dst: &NodeKey) -> bool {
        let (Some(src_id), Some(dst_id)) = (self.device_for_key(src), self.device_for_key(dst)) else {
            return false;
        };
        let snap = self.current_snapshot();
        let (Some(&si), true) = (snap.index.get(&src_id), snap.index.contains_key(&dst_id)) else {
            return false;
        };
        self.policy().compile_for(&snap.infos[si], &snap.infos).visible_peers.contains(&dst_id)
    }

    /// DERP: 노드 키 소유는 DERP 핸드셰이크가 증명했다. 등록되어 있고 만료·로그아웃되지 않았으면 허용.
    fn authenticate_key(&self, node_key: &NodeKey) -> bool {
        self.authenticate_node_key(node_key).is_ok()
    }
}
