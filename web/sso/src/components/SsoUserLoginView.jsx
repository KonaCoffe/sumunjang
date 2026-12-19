import React, { useState, useEffect } from 'react';

export const DEFAULT_BRANDING = {
  logo_type: 'emoji',
  logo_value: '🦀',
  logo_height: 48,
  page_title: 'Sumunjang Single Sign-On',
  header_title: 'Sumunjang Single Sign-On',
  header_subtitle: 'Agentless 중앙 웹 세션 기반 통합 인증',
  username_label: '아이디',
  username_placeholder: '아이디를 입력하세요',
  password_label: '비밀번호',
  password_placeholder: '비밀번호를 입력하세요',
  submit_button_text: '로그인 및 계속',
  notice_enabled: false,
  notice_type: 'info',
  notice_text: '',
  footer_text: '',
  primary_color: '#38bdf8',
  button_color: '#0284c7',
  show_demo_accounts: true,
  show_portal_link: true,
};

export default function SsoUserLoginView({
  branding: customBranding,
  previewMode = false,
  previewState = 'login',
}) {
  const searchParams = new URLSearchParams(window.location.search);
  const clientId = searchParams.get('client_id') || '';
  const redirectUri = searchParams.get('redirect_uri') || '';
  // Same-site relative path to continue to after login (e.g. a pending SAML request). Anything else is ignored.
  const rawReturnTo = searchParams.get('return_to') || '';
  const returnTo =
    rawReturnTo.startsWith('/') && !rawReturnTo.startsWith('//') && !rawReturnTo.includes('\\') ? rawReturnTo : '';
  const stateParam = searchParams.get('state') || '';
  const codeChallenge = searchParams.get('code_challenge') || '';
  const codeChallengeMethod = searchParams.get('code_challenge_method') || '';
  const nonce = searchParams.get('nonce') || '';

  const [serverBranding, setServerBranding] = useState(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [activeSession, setActiveSession] = useState(null);
  const [showFormAnyway, setShowFormAnyway] = useState(false);
  const [previewMsg, setPreviewMsg] = useState('');
  const [idps, setIdps] = useState([]);
  // End-user TOTP MFA: null -> 'code' (enter code) | 'setup' (scan QR) | 'recovery' (show recovery codes)
  const [mfaStep, setMfaStep] = useState(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaSetup, setMfaSetup] = useState(null);
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  // Expired password: renew in place (current password = what was just typed)
  const [renewing, setRenewing] = useState(false);
  const [newPassword, setNewPassword] = useState('');
  const [newPassword2, setNewPassword2] = useState('');
  const [infoMsg, setInfoMsg] = useState('');

  const effectiveBranding = customBranding || serverBranding || DEFAULT_BRANDING;

  // External identity providers (Google, Microsoft, ...) and errors handed back by /oauth2/v1/idp/*/callback
  useEffect(() => {
    if (previewMode) return;
    fetch('/oauth2/v1/idps')
      .then((r) => (r.ok ? r.json() : []))
      .then((list) => Array.isArray(list) && setIdps(list))
      .catch(() => {});
    const idpError = new URLSearchParams(window.location.search).get('idp_error');
    if (idpError) {
      const messages = {
        login_failed: '외부 계정으로 로그인하지 못했습니다. 허용된 계정인지 확인해 주세요.',
        idp_denied: '외부 계정 로그인이 취소되었거나 거부되었습니다.',
        invalid_state: '로그인 요청이 만료되었거나 올바르지 않습니다. 다시 시도해 주세요.',
        idp_unavailable: '외부 로그인 제공자에 연결할 수 없습니다.',
      };
      setErrorMsg(messages[idpError] || '외부 계정 로그인 중 오류가 발생했습니다.');
    }
  }, [previewMode]);

  useEffect(() => {
    if (!previewMode) {
      if (effectiveBranding.page_title) {
        document.title = effectiveBranding.page_title;
      }
      // Check if an active master session and branding already exist
      fetch('/oauth2/v1/session/status', { credentials: 'include' })
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (data) {
            if (data.branding) {
              setServerBranding(data.branding);
            }
            if (data.authenticated && data.user) {
              if (returnTo) {
                window.location.href = returnTo;
                return;
              }
              setActiveSession(data);
            }
          }
        })
        .catch(() => {});
    }
  }, [previewMode, effectiveBranding.page_title]);

  const displaySession =
    previewMode && previewState === 'session'
      ? activeSession || {
          user: {
            name: '홍길동',
            username: 'gildong',
            department: '클라우드플랫폼팀',
            email: 'gildong@example.com',
          },
        }
      : activeSession;

  const handleContinueWithActiveSession = async () => {
    if (previewMode) {
      setPreviewMsg('✅ [미리보기] 활성 세션으로 인증 진행 완료 (시뮬레이션)');
      setTimeout(() => setPreviewMsg(''), 3000);
      return;
    }

    if (!clientId) {
      window.location.href = '/sso/portal';
      return;
    }
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await fetch('/oauth2/v1/session/authorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          client_id: clientId,
          redirect_uri: redirectUri || undefined,
          code_challenge: codeChallenge || undefined,
          code_challenge_method: codeChallengeMethod || undefined,
          nonce: nonce || undefined,
          state: stateParam || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error_description || data.error || '인가 실패');
      }
      if (redirectUri) {
        const sep = redirectUri.includes('?') ? '&' : '?';
        let target = `${redirectUri}${sep}code=${encodeURIComponent(data.code)}`;
        if (stateParam) {
          target += `&state=${encodeURIComponent(stateParam)}`;
        }
        window.location.href = target;
      } else {
        window.location.href = '/sso/portal';
      }
    } catch (err) {
      setErrorMsg(err.message);
      setLoading(false);
    }
  };

  const mfaPost = async (path, extra = {}) => {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ username: username.trim(), password: password.trim(), ...extra }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error_description || '요청에 실패했습니다.');
    return data;
  };

  const submitRenewal = async (e) => {
    if (e) e.preventDefault();
    setErrorMsg('');
    if (newPassword !== newPassword2) {
      setErrorMsg('새 비밀번호가 서로 일치하지 않습니다.');
      return;
    }
    setLoading(true);
    try {
      const res = await fetch('/oauth2/v1/password/change', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim(),
          current_password: password.trim(),
          new_password: newPassword,
          mfa_code: mfaCode.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok && data.error === 'mfa_required') {
        setMfaStep('code');
        setErrorMsg('2단계 인증 코드를 입력한 뒤 다시 시도하세요.');
      } else if (!res.ok) {
        throw new Error(data.error_description || '비밀번호를 변경하지 못했습니다.');
      } else {
        setRenewing(false);
        setPassword('');
        setNewPassword('');
        setNewPassword2('');
        setMfaCode('');
        setMfaStep(null);
        setInfoMsg('비밀번호가 변경되었습니다. 새 비밀번호로 로그인하세요.');
      }
    } catch (err) {
      setErrorMsg(err.message);
    }
    setLoading(false);
  };

  const startMfaSetup = async () => {
    try {
      setMfaSetup(await mfaPost('/oauth2/v1/mfa/setup'));
      setMfaCode('');
      setMfaStep('setup');
    } catch (err) {
      setErrorMsg(err.message);
    }
    setLoading(false);
  };

  const confirmMfaSetup = async () => {
    setLoading(true);
    setErrorMsg('');
    try {
      const data = await mfaPost('/oauth2/v1/mfa/enable', { code: mfaCode.trim() });
      setRecoveryCodes(data.recovery_codes || []);
      setMfaCode('');
      setMfaStep('recovery');
    } catch (err) {
      setErrorMsg(err.message);
    }
    setLoading(false);
  };

  const handleLoginSubmit = async (e) => {
    if (e) e.preventDefault();
    if (previewMode) {
      setPreviewMsg(`✅ [미리보기] 계정 '${username}' 로그인 성공 (시뮬레이션)`);
      setTimeout(() => setPreviewMsg(''), 3000);
      return;
    }

    setLoading(true);
    setErrorMsg('');

    try {
      const res = await fetch('/oauth2/v1/session/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          username: username.trim(),
          password: password.trim(),
          client_id: clientId || undefined,
          redirect_uri: redirectUri || undefined,
          state: stateParam || undefined,
          code_challenge: codeChallenge || undefined,
          code_challenge_method: codeChallengeMethod || undefined,
          nonce: nonce || undefined,
          mfa_code: mfaCode.trim() || undefined,
        }),
      });

      const data = await res.json();
      if (!res.ok && data.error === 'password_expired') {
        setRenewing(true);
        setLoading(false);
        return;
      }
      if (!res.ok && data.error === 'mfa_required') {
        setMfaStep('code');
        setLoading(false);
        return;
      }
      if (!res.ok && data.error === 'mfa_setup_required') {
        await startMfaSetup();
        return;
      }
      if (!res.ok) {
        throw new Error(data.error_description || '로그인에 실패했습니다.');
      }

      if (data.consent_url) {
        window.location.href = data.consent_url;
      } else if (returnTo) {
        window.location.href = returnTo;
      } else if (data.redirect_uri) {
        window.location.href = data.redirect_uri;
      } else if (redirectUri && data.code) {
        const sep = redirectUri.includes('?') ? '&' : '?';
        let target = `${redirectUri}${sep}code=${encodeURIComponent(data.code)}`;
        if (stateParam) {
          target += `&state=${encodeURIComponent(stateParam)}`;
        }
        window.location.href = target;
      } else {
        window.location.href = '/sso/portal';
      }
    } catch (err) {
      setErrorMsg(err.message);
      setLoading(false);
    }
  };

  const quickFill = (u, p) => {
    setUsername(u);
    setPassword(p);
  };

  const logoH = effectiveBranding.logo_height || 48;

  return (
    <div className="login-wrapper" style={previewMode ? { minHeight: 'auto', padding: 0 } : undefined}>
      <div
        className="login-card"
        style={{
          maxWidth: 440,
          width: '100%',
          padding: 32,
          margin: previewMode ? '0 auto' : undefined,
          boxShadow: previewMode ? '0 10px 30px rgba(0,0,0,0.4)' : undefined,
        }}
      >
        {/* Header: Logo & Titles */}
        <div style={{ textAlign: 'center', marginBottom: 20 }}>
          {effectiveBranding.logo_type === 'image' && effectiveBranding.logo_value ? (
            <div style={{ textAlign: 'center', marginBottom: 12 }}>
              <img
                src={effectiveBranding.logo_value}
                alt="Logo"
                style={{
                  maxHeight: logoH,
                  maxWidth: '100%',
                  objectFit: 'contain',
                  display: 'inline-block',
                }}
              />
            </div>
          ) : effectiveBranding.logo_type === 'emoji' && effectiveBranding.logo_value ? (
            <div
              style={{
                fontSize: logoH,
                lineHeight: 1.1,
                marginBottom: 8,
                textAlign: 'center',
              }}
            >
              {effectiveBranding.logo_value}
            </div>
          ) : null}

          <h2
            style={{
              margin: 0,
              color: effectiveBranding.primary_color || '#38bdf8',
              fontSize: 22,
              fontWeight: 700,
            }}
          >
            {effectiveBranding.header_title || 'Sumunjang Single Sign-On'}
          </h2>
          {effectiveBranding.header_subtitle && (
            <p style={{ margin: '6px 0 0', color: '#94a3b8', fontSize: 13, lineHeight: 1.4 }}>
              {effectiveBranding.header_subtitle}
            </p>
          )}
        </div>

        {/* Notice Banner */}
        {effectiveBranding.notice_enabled && effectiveBranding.notice_text && (
          <div
            style={{
              background:
                effectiveBranding.notice_type === 'warning'
                  ? 'rgba(245, 158, 11, 0.14)'
                  : effectiveBranding.notice_type === 'success'
                  ? 'rgba(16, 185, 129, 0.14)'
                  : 'rgba(56, 189, 248, 0.12)',
              border: `1px solid ${
                effectiveBranding.notice_type === 'warning'
                  ? '#f59e0b'
                  : effectiveBranding.notice_type === 'success'
                  ? '#10b981'
                  : '#0284c7'
              }`,
              color:
                effectiveBranding.notice_type === 'warning'
                  ? '#fbbf24'
                  : effectiveBranding.notice_type === 'success'
                  ? '#34d399'
                  : '#7dd3fc',
              padding: '10px 14px',
              borderRadius: 8,
              marginBottom: 16,
              fontSize: 13,
              lineHeight: 1.5,
              wordBreak: 'break-word',
            }}
          >
            <span style={{ marginRight: 6 }}>
              {effectiveBranding.notice_type === 'warning'
                ? '⚠️'
                : effectiveBranding.notice_type === 'success'
                ? '✅'
                : '📢'}
            </span>
            {effectiveBranding.notice_text}
          </div>
        )}

        {clientId && (
          <div
            style={{
              background: 'rgba(56, 189, 248, 0.08)',
              border: '1px solid rgba(56, 189, 248, 0.25)',
              borderRadius: 8,
              padding: '10px 14px',
              marginBottom: 18,
              fontSize: 13,
            }}
          >
            <div style={{ color: '#94a3b8', fontSize: 12 }}>인증 요청 애플리케이션:</div>
            <div style={{ fontWeight: 600, color: '#f8fafc', marginTop: 2 }}>
              <code>{clientId}</code>
            </div>
            {redirectUri && (
              <div style={{ color: '#64748b', fontSize: 11, marginTop: 4, wordBreak: 'break-all' }}>
                복귀 주소: {redirectUri}
              </div>
            )}
          </div>
        )}

        {previewMsg && (
          <div
            style={{
              background: 'rgba(16, 185, 129, 0.18)',
              border: '1px solid #10b981',
              color: '#34d399',
              padding: '9px 12px',
              borderRadius: 8,
              marginBottom: 14,
              fontSize: 12.5,
              textAlign: 'center',
            }}
          >
            {previewMsg}
          </div>
        )}

        {errorMsg && (
          <div
            style={{
              background: 'rgba(239, 68, 68, 0.15)',
              border: '1px solid #ef4444',
              color: '#f87171',
              padding: '10px 12px',
              borderRadius: 8,
              marginBottom: 16,
              fontSize: 13,
            }}
          >
            {errorMsg}
          </div>
        )}

        {displaySession && !showFormAnyway ? (
          <div style={{ textAlign: 'center' }}>
            <div
              style={{
                background: 'rgba(16, 185, 129, 0.12)',
                border: '1px solid #10b981',
                borderRadius: 10,
                padding: '16px',
                marginBottom: 20,
              }}
            >
              <div style={{ fontSize: 14, color: '#34d399', fontWeight: 600 }}>
                현재 활성화된 마스터 세션
              </div>
              <div style={{ fontSize: 18, fontWeight: 700, color: '#f8fafc', marginTop: 6 }}>
                {displaySession.user.name} ({displaySession.user.username})
              </div>
              <div style={{ fontSize: 12, color: '#94a3b8', marginTop: 4 }}>
                {displaySession.user.department} · {displaySession.user.email}
              </div>
            </div>

            <button
              type="button"
              className="btn btn-primary"
              style={{
                width: '100%',
                padding: '12px',
                fontSize: 15,
                marginBottom: 10,
                backgroundColor: effectiveBranding.button_color || '#0284c7',
                borderColor: effectiveBranding.button_color || '#0284c7',
              }}
              onClick={handleContinueWithActiveSession}
              disabled={loading}
            >
              {loading ? '인증 처리 중...' : `[${displaySession.user.name}] 계정으로 계속하기`}
            </button>

            <button
              type="button"
              className="btn btn-secondary"
              style={{ width: '100%', padding: '9px', fontSize: 13 }}
              onClick={() => setShowFormAnyway(true)}
            >
              다른 계정으로 로그인
            </button>
          </div>
        ) : (
          renewing ? (
          <form onSubmit={submitRenewal}>
            <div style={{ fontSize: 13, color: '#fbbf24', marginBottom: 10 }}>
              비밀번호가 만료되었습니다. 새 비밀번호를 설정하세요.
            </div>
            <div className="form-group">
              <label>새 비밀번호</label>
              <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoFocus required />
            </div>
            <div className="form-group">
              <label>새 비밀번호 확인</label>
              <input type="password" value={newPassword2} onChange={(e) => setNewPassword2(e.target.value)} required />
            </div>
            {mfaStep === 'code' && (
              <div className="form-group">
                <label>인증 코드</label>
                <input type="text" inputMode="numeric" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} required />
              </div>
            )}
            <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: '12px', marginTop: 8 }} disabled={loading}>
              {loading ? '처리 중...' : '비밀번호 변경'}
            </button>
            <button type="button" className="btn btn-secondary" style={{ width: '100%', padding: '9px', fontSize: 13, marginTop: 8 }} onClick={() => { setRenewing(false); setErrorMsg(''); }}>
              취소
            </button>
          </form>
          ) : (
          <form onSubmit={handleLoginSubmit}>
            {infoMsg && (
              <div style={{ fontSize: 13, color: '#34d399', marginBottom: 10 }}>{infoMsg}</div>
            )}
            {effectiveBranding.show_demo_accounts !== false && (
              <div style={{ marginBottom: 12 }}>
                <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 6 }}>데모 계정 선택:</div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 6 }}>
                  <button
                    type="button"
                    style={{
                      background: '#1e293b',
                      border: '1px solid #475569',
                      color: '#93c5fd',
                      padding: '6px 4px',
                      borderRadius: 6,
                      fontSize: 11,
                      cursor: 'pointer',
                    }}
                    onClick={() => quickFill('gildong', 'pass1234')}
                  >
                    홍길동<br />(gildong)
                  </button>
                  <button
                    type="button"
                    style={{
                      background: '#1e293b',
                      border: '1px solid #475569',
                      color: '#93c5fd',
                      padding: '6px 4px',
                      borderRadius: 6,
                      fontSize: 11,
                      cursor: 'pointer',
                    }}
                    onClick={() => quickFill('dev', 'dev1234')}
                  >
                    김개발<br />(dev)
                  </button>
                  <button
                    type="button"
                    style={{
                      background: '#1e293b',
                      border: '1px solid #475569',
                      color: '#93c5fd',
                      padding: '6px 4px',
                      borderRadius: 6,
                      fontSize: 11,
                      cursor: 'pointer',
                    }}
                    onClick={() => quickFill('admin', 'admin1234')}
                  >
                    한관리<br />(admin)
                  </button>
                </div>
              </div>
            )}

            <div className="form-group">
              <label>{effectiveBranding.username_label || '아이디'}</label>
              <input
                type="text"
                value={username}
                placeholder={effectiveBranding.username_placeholder || '아이디를 입력하세요'}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoFocus={!previewMode}
              />
            </div>

            <div className="form-group">
              <label>{effectiveBranding.password_label || '비밀번호'}</label>
              <input
                type="password"
                value={password}
                placeholder={effectiveBranding.password_placeholder || '비밀번호를 입력하세요'}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>

            {mfaStep === 'code' && (
              <div className="form-group">
                <label>인증 코드 (인증 앱의 6자리 또는 복구 코드)</label>
                <input
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={mfaCode}
                  placeholder="123456"
                  onChange={(e) => setMfaCode(e.target.value)}
                  autoFocus
                  required
                />
              </div>
            )}

            {mfaStep === 'setup' && mfaSetup && (
              <div className="form-group" style={{ textAlign: 'center' }}>
                <div style={{ fontSize: 13, color: '#fbbf24', marginBottom: 8 }}>
                  2단계 인증 등록이 필요합니다. 인증 앱(Google Authenticator 등)으로 QR을 스캔하세요.
                </div>
                {mfaSetup.qr_svg && (
                  <img
                    alt="TOTP QR"
                    style={{ background: '#fff', padding: 6, borderRadius: 8, width: 200, height: 200 }}
                    src={`data:image/svg+xml;utf8,${encodeURIComponent(mfaSetup.qr_svg)}`}
                  />
                )}
                <div style={{ fontSize: 11, color: '#94a3b8', margin: '8px 0', wordBreak: 'break-all' }}>
                  수동 입력 키: <code>{mfaSetup.secret}</code>
                </div>
                <input
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={mfaCode}
                  placeholder="앱에 표시된 6자리 코드"
                  onChange={(e) => setMfaCode(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: '100%', padding: '10px', marginTop: 8 }}
                  onClick={confirmMfaSetup}
                  disabled={loading || !mfaCode.trim()}
                >
                  등록 확인
                </button>
              </div>
            )}

            {mfaStep === 'recovery' && (
              <div className="form-group">
                <div style={{ fontSize: 13, color: '#34d399', marginBottom: 6 }}>
                  등록 완료. 복구 코드는 지금만 표시됩니다. 안전한 곳에 보관하세요(각 1회용).
                </div>
                <pre style={{ background: '#0f172a', padding: 10, borderRadius: 8, fontSize: 13, userSelect: 'all' }}>
                  {recoveryCodes.join('\n')}
                </pre>
                <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 8 }}>
                  다음 인증 코드가 갱신되면(최대 30초) 그 코드로 로그인하세요.
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: '100%', padding: '10px' }}
                  onClick={() => {
                    setRecoveryCodes([]);
                    setMfaStep('code');
                  }}
                >
                  계속
                </button>
              </div>
            )}

            {mfaStep !== 'setup' && mfaStep !== 'recovery' && (
            <button
              type="submit"
              className="btn btn-primary"
              style={{
                width: '100%',
                padding: '12px',
                fontSize: 15,
                marginTop: 8,
                backgroundColor: effectiveBranding.button_color || '#0284c7',
                borderColor: effectiveBranding.button_color || '#0284c7',
              }}
              disabled={loading}
            >
              {loading ? '인증 처리 중...' : (effectiveBranding.submit_button_text || '로그인 및 계속')}
            </button>
            )}

            {displaySession && (
              <button
                type="button"
                className="btn btn-secondary"
                style={{ width: '100%', padding: '9px', fontSize: 13, marginTop: 8 }}
                onClick={() => setShowFormAnyway(false)}
              >
                활성 세션으로 돌아가기
              </button>
            )}
          </form>
          )
        )}

        {/* Footer Text */}
        {effectiveBranding.footer_text && (
          <div
            style={{
              marginTop: 16,
              textAlign: 'center',
              fontSize: 12,
              color: '#64748b',
              lineHeight: 1.5,
              wordBreak: 'break-word',
            }}
          >
            {effectiveBranding.footer_text}
          </div>
        )}

        {!previewMode && idps.length > 0 && (
          <div style={{ marginTop: 16 }}>
            <div style={{ textAlign: 'center', fontSize: 12, color: '#64748b', marginBottom: 8 }}>또는</div>
            {idps.map((p) => (
              <a
                key={p.id}
                href={`/oauth2/v1/idp/${encodeURIComponent(p.id)}/start?return_to=${encodeURIComponent(
                  window.location.pathname + window.location.search
                )}`}
                style={{
                  display: 'block',
                  textAlign: 'center',
                  padding: '10px 12px',
                  marginBottom: 8,
                  borderRadius: 8,
                  border: '1px solid #475569',
                  color: '#e2e8f0',
                  textDecoration: 'none',
                  fontSize: 14,
                }}
              >
                {p.display_name || p.id} 계정으로 로그인
              </a>
            ))}
          </div>
        )}

        {!previewMode && (
          <div style={{ marginTop: 14, textAlign: 'center', fontSize: 12 }}>
            <a href="/sso/forgot" style={{ color: '#94a3b8', textDecoration: 'none' }}>
              비밀번호를 잊으셨나요?
            </a>
          </div>
        )}

        {/* Bottom Navigation Links */}
        {effectiveBranding.show_portal_link !== false && (
          <div
            style={{
              marginTop: 22,
              paddingTop: 16,
              borderTop: '1px solid #334155',
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              fontSize: 12,
            }}
          >
            {effectiveBranding.show_portal_link !== false && (
              <a
                href={previewMode ? '#preview' : '/sso/portal'}
                onClick={previewMode ? (e) => e.preventDefault() : undefined}
                style={{ color: effectiveBranding.primary_color || '#38bdf8', textDecoration: 'none' }}
              >
                🌐 내 SSO 포털
              </a>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
