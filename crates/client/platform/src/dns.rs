//! DNS 공용 도우미. 파일 이름·레지스트리 키로 쓰이므로 도메인은 엄격하게 검사한다.

use crate::{PlatformError, Result};

/// 소문자로 바꾸고 앞뒤 점을 뗀다. 쓸 수 없는 이름이면 오류.
pub fn normalize_domain(s: &str) -> Result<String> {
    let d = s.trim().trim_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if ok {
        Ok(d)
    } else {
        Err(PlatformError::InvalidInput(format!("DNS 도메인으로 쓸 수 없습니다: {s:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects() {
        assert_eq!(normalize_domain(".Mesh.Sumunjang.Internal.").unwrap(), "mesh.sumunjang.internal");
        for bad in ["", "..", "a..b", "../etc", "a/b", "-a.b", "a b", &"x".repeat(64)] {
            assert!(normalize_domain(bad).is_err(), "{bad:?}");
        }
    }
}
