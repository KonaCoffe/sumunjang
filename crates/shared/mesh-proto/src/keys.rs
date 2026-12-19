//! WireGuard(Curve25519) 공개키. JSON에서는 표준 base64(44자) 문자열이다.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// 기기의 WireGuard 공개키. 기기 식별과 피어 설정에 함께 쓴다.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeKey(pub [u8; 32]);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("base64 형식이 아닙니다")]
    Base64,
    #[error("키 길이가 32바이트가 아닙니다({0})")]
    Length(usize),
}

impl NodeKey {
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// 로그에 쓸 짧은 표시(앞 8자).
    pub fn short(&self) -> String {
        self.to_base64()[..8].to_string()
    }
}

impl FromStr for NodeKey {
    type Err = KeyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v = STANDARD.decode(s.trim()).map_err(|_| KeyError::Base64)?;
        let arr: [u8; 32] = v.as_slice().try_into().map_err(|_| KeyError::Length(v.len()))?;
        Ok(Self(arr))
    }
}

impl fmt::Display for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeKey({})", self.short())
    }
}

impl Serialize for NodeKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for NodeKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let k = NodeKey([7; 32]);
        let s = serde_json::to_string(&k).unwrap();
        assert_eq!(s.len(), 46);
        let back: NodeKey = serde_json::from_str(&s).unwrap();
        assert_eq!(back, k);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!("!!".parse::<NodeKey>(), Err(KeyError::Base64));
        assert_eq!("AAAA".parse::<NodeKey>(), Err(KeyError::Length(3)));
    }
}
