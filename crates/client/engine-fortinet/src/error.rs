use crate::ppp::{FrameError, PppError};

/// 엔진 오류. 메시지에 비밀번호·토큰·쿠키를 담지 않는다.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum FortiError {
    #[error("설정 오류: {0}")]
    Config(String),
    #[error("게이트웨이가 로그인을 거절했습니다(아이디·비밀번호·realm 확인)")]
    AuthRefused,
    #[error("2단계 인증 토큰이 필요합니다{}", if .0.is_empty() { String::new() } else { format!(": {}", .0) })]
    NeedOtp(String),
    #[error("게이트웨이가 2단계 인증 토큰을 거절했습니다")]
    OtpRefused,
    #[error("게이트웨이 인증서 지문이 프로필에 고정한 값과 다릅니다(게이트웨이가 아닌 상대일 수 있습니다)")]
    PinMismatch,
    #[error("게이트웨이가 PPP 터널 방식을 제공하지 않습니다")]
    NoPpp,
    #[error("게이트웨이 세션이 끝났습니다(다시 로그인해야 합니다)")]
    SessionExpired,
    #[error("TLS 오류: {0}")]
    Tls(String),
    #[error("입출력 오류: {0}")]
    Io(String),
    #[error("HTTP 오류: {0}")]
    Http(String),
    #[error("시간 초과: {0}")]
    Timeout(&'static str),
    #[error("터널 프레임 오류: {0}")]
    Frame(#[from] FrameError),
    #[error("PPP 오류: {0}")]
    Ppp(#[from] PppError),
    #[error("게이트웨이가 터널 요청에 {0:?}로 답했습니다")]
    TunnelRefused(String),
}

impl FortiError {
    /// 다시 시도해도 고쳐지지 않는 오류. 거절된 로그인을 되풀이하면 계정이 잠길 수 있고,
    /// 지문 불일치는 상대가 게이트웨이가 아니라는 뜻이다.
    pub fn is_fatal(&self) -> bool {
        matches!(self, FortiError::Config(_) | FortiError::AuthRefused | FortiError::NeedOtp(_) | FortiError::OtpRefused | FortiError::PinMismatch | FortiError::NoPpp)
    }
}
