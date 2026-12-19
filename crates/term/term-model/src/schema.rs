//! The option table. `schema/protocols.json` is the single source; this module only parses it.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ModelError, Protocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OptionType {
    Bool,
    Int,
    String,
    /// Several lines.
    Text,
    Enum,
    /// A file on this PC, the UI offers a picker.
    Path,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionSpec {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub help: String,
    pub group: String,
    #[serde(rename = "type")]
    pub kind: OptionType,
    pub default: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub min: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max: i64,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolInfo {
    pub id: Protocol,
    pub label: String,
    #[serde(rename = "defaultPort")]
    pub default_port: i64,
    /// Which of the basic connection fields apply: host, port, user, keyFile.
    pub fields: Vec<String>,
    pub options: Vec<OptionSpec>,
}

const SCHEMA_JSON: &str = include_str!("../../schema/protocols.json");

/// Every protocol with its settings, in the file's order.
pub fn describe() -> &'static [ProtocolInfo] {
    static TABLE: OnceLock<Vec<ProtocolInfo>> = OnceLock::new();
    TABLE.get_or_init(|| {
        serde_json::from_str(SCHEMA_JSON).expect("schema/protocols.json matches ProtocolInfo")
    })
}

pub fn info(p: Protocol) -> &'static ProtocolInfo {
    describe()
        .iter()
        .find(|i| i.id == p)
        .expect("schema/protocols.json describes every protocol")
}

pub(crate) fn option_spec(p: Protocol, key: &str) -> Option<&'static OptionSpec> {
    info(p).options.iter().find(|o| o.key == key)
}

/// The value as an integer if it is a whole number. JSON written by other tools may spell 5 as 5.0.
fn whole_number(v: &Value) -> Option<i64> {
    let n = v.as_number()?;
    if let Some(i) = n.as_i64() {
        return Some(i);
    }
    let f = n.as_f64()?;
    // 2^63 is exactly representable as f64; anything at or past it does not fit an i64.
    let limit = -(i64::MIN as f64);
    (f.fract() == 0.0 && f >= -limit && f < limit).then_some(f as i64)
}

impl OptionSpec {
    pub fn check(&self, v: &Value) -> Result<(), ModelError> {
        let key = || self.key.clone();
        match self.kind {
            OptionType::Bool => {
                if !v.is_boolean() {
                    return Err(ModelError::OptionNotBool(key()));
                }
            }
            OptionType::Int => {
                let n = whole_number(v).ok_or_else(|| ModelError::OptionNotWhole(key()))?;
                if self.max > 0 && (n < self.min || n > self.max) {
                    return Err(ModelError::OptionRange {
                        key: key(),
                        min: self.min,
                        max: self.max,
                    });
                }
            }
            OptionType::Enum => {
                let s = v.as_str().ok_or_else(|| ModelError::OptionNotText(key()))?;
                if !self.choices.iter().any(|c| c == s) {
                    return Err(ModelError::OptionNotChoice {
                        key: key(),
                        choices: self.choices.join(" "),
                    });
                }
            }
            OptionType::String | OptionType::Text | OptionType::Path => {
                if !v.is_string() {
                    return Err(ModelError::OptionNotText(key()));
                }
            }
        }
        Ok(())
    }
}
