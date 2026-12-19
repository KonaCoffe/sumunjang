//! 표준 WireGuard 엔진(설계 4.2): `.conf` 가져오기, 보관, 연결.
//!
//! - [`conf`]: wg-quick 형식 파서와 0/0 판단(순수 함수)
//! - [`store`]: 가져온 설정 보관(비밀키는 OS 비밀 저장소에만)
//! - [`engine`]: boringtun 런타임. 에이전트의 규칙표에서 서버 규칙(잠김) 뒤에 붙는 사용자 엔진이다.

pub mod conf;
pub mod engine;
pub mod store;

pub use conf::ImportOptions;
pub use engine::WgEngine;
pub use store::{WgProfile, WgStore};
