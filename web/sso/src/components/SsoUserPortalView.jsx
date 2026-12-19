import React, { useState, useEffect } from 'react';

export default function SsoUserPortalView() {
  const [session, setSession] = useState(null);
  const [loading, setLoading] = useState(true);
  const [ticketLoading, setTicketLoading] = useState(false);
  const [actionMsg, setActionMsg] = useState('');
  const [consents, setConsents] = useState([]);
  const [mySessions, setMySessions] = useState([]);
  const [myDevices, setMyDevices] = useState({ enabled: false, items: [] });
  const [activity, setActivity] = useState([]);
  const [showSecurity, setShowSecurity] = useState(false);

  const getJson = (url, fallback) =>
    fetch(url, { credentials: 'include' })
      .then((r) => (r.ok ? r.json() : fallback))
      .catch(() => fallback);

  const loadSecurity = () => {
    getJson('/oauth2/v1/me/sessions', { items: [] }).then((d) => setMySessions(d.items || []));
    getJson('/oauth2/v1/me/devices', { enabled: false, items: [] }).then(setMyDevices);
    getJson('/oauth2/v1/me/activity', { items: [] }).then((d) => setActivity(d.items || []));
  };

  const revokeSession = async (s) => {
    const msg = s.current ? '지금 사용 중인 이 세션을 로그아웃합니다. 계속할까요?' : '이 기기의 세션을 로그아웃할까요?';
    if (!window.confirm(msg)) return;
    const r = await fetch(`/oauth2/v1/me/sessions/${encodeURIComponent(s.handle)}/revoke`, { method: 'POST', credentials: 'include' });
    if (r.ok && s.current) {
      window.location.href = '/sso/login';
      return;
    }
    loadSecurity();
  };

  const revokeOthers = async () => {
    if (!window.confirm('이 세션을 제외한 모든 기기에서 로그아웃합니다. 계속할까요?')) return;
    await fetch('/oauth2/v1/me/sessions/revoke-others', { method: 'POST', credentials: 'include' });
    loadSecurity();
  };

  const forgetDevice = async (d) => {
    if (!window.confirm('이 기기를 목록에서 삭제할까요? 다음 로그인은 "새 기기"로 취급됩니다.')) return;
    await fetch(`/oauth2/v1/me/devices/${encodeURIComponent(d.device)}`, { method: 'DELETE', credentials: 'include' });
    loadSecurity();
  };

  const loadConsents = () =>
    fetch('/oauth2/v1/consents', { credentials: 'include' })
      .then((r) => (r.ok ? r.json() : { items: [] }))
      .then((d) => setConsents(d.items || []))
      .catch(() => {});

  const revokeConsent = async (c) => {
    if (!window.confirm(`'${c.app_name}'의 접근 승인을 철회할까요? 이 앱의 로그인 갱신(리프레시 토큰)도 끊깁니다.`)) return;
    await fetch(`/oauth2/v1/consents/${encodeURIComponent(c.client_id)}`, { method: 'DELETE', credentials: 'include' });
    loadConsents();
  };

  const loadSession = () => {
    setLoading(true);
    fetch('/oauth2/v1/session/status', { credentials: 'include' })
      .then((r) => r.json())
      .then((data) => {
        setSession(data);
        setLoading(false);
      })
      .catch((e) => {
        console.error(e);
        setLoading(false);
      });
  };

  useEffect(() => {
    loadSession();
    loadConsents();
    loadSecurity();
  }, []);

  useEffect(() => {
    if (session?.branding?.page_title) {
      document.title = `${session.branding.page_title} - 포털`;
    }
  }, [session]);

  const handleLogout = async () => {
    try {
      await fetch('/oauth2/v1/session/logout', {
        method: 'POST',
        credentials: 'include',
      });
      window.location.href = '/sso/login';
    } catch (e) {
      alert('로그아웃 오류: ' + e.message);
    }
  };

  const handleLaunchApp = async (app) => {
    try {
      setTicketLoading(true);
      setActionMsg(`앱 '${app.app_name}' 실행을 위한 일회용 세션 티켓 발급 중...`);

      const res = await fetch('/oauth2/v1/session/ticket', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          target_client_id: app.client_id,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error_description || '세션 티켓 발급 실패');
      }

      const ticket = data.session_ticket;
      setActionMsg(`🎟️ 발급 완료 (ticket=${ticket}). 앱으로 이동합니다...`);

      // Determine target destination URL
      let targetUrl = app.launch_url_or_path || (app.redirect_uris && app.redirect_uris[0]) || '';
      if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
        // Native custom scheme or path
        if (targetUrl.includes('://')) {
          const sep = targetUrl.includes('?') ? '&' : '?';
          window.location.href = `${targetUrl}${sep}sso_ticket=${encodeURIComponent(ticket)}`;
          return;
        }
      }

      // If web app, redirect via Auth Server /oauth2/v1/authorize with session_ticket
      const redirectUri = (app.redirect_uris && app.redirect_uris[0]) || targetUrl;
      const ssoUrl = `/oauth2/v1/authorize?client_id=${encodeURIComponent(
        app.client_id
      )}&redirect_uri=${encodeURIComponent(redirectUri)}&session_ticket=${encodeURIComponent(
        ticket
      )}`;

      window.open(ssoUrl, '_blank');
      setTicketLoading(false);
    } catch (err) {
      alert('앱 실행 오류: ' + err.message);
      setTicketLoading(false);
      setActionMsg('');
    }
  };

  if (loading) {
    return (
      <div className="login-wrapper">
        <div className="login-card" style={{ textAlign: 'center', padding: 40 }}>
          <div style={{ color: '#38bdf8', fontSize: 16 }}>🔄 마스터 세션 확인 중...</div>
        </div>
      </div>
    );
  }

  if (!session || !session.authenticated || !session.user) {
    return (
      <div className="login-wrapper">
        <div className="login-card" style={{ maxWidth: 440, textAlign: 'center', padding: 32 }}>
          <div style={{ fontSize: 36, marginBottom: 8 }}>🔒</div>
          <h2 style={{ color: '#f8fafc', fontSize: 20, margin: '0 0 8px' }}>
            로그인된 세션이 없습니다
          </h2>
          <p style={{ color: '#94a3b8', fontSize: 13, marginBottom: 24 }}>
            사내 업무 시스템에 접근하려면 먼저 SSO 마스터 로그인을 진행해 주세요.
          </p>
          <a
            href="/sso/login"
            className="btn btn-primary"
            style={{ display: 'inline-block', padding: '10px 24px', textDecoration: 'none' }}
          >
            🔑 SSO 로그인 화면으로 이동
          </a>
        </div>
      </div>
    );
  }

  const { user } = session;

  return (
    <div style={{ minHeight: '100vh', background: '#0b1120', color: '#f8fafc', padding: '24px 20px' }}>
      <div style={{ maxWidth: 880, margin: '0 auto' }}>
        {/* Topbar */}
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 24,
            paddingBottom: 16,
            borderBottom: '1px solid #1e293b',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            {session?.branding?.logo_type === 'image' && session?.branding?.logo_value ? (
              <img
                src={session.branding.logo_value}
                alt="Logo"
                style={{ maxHeight: 32, maxWidth: 48, objectFit: 'contain' }}
              />
            ) : session?.branding?.logo_type === 'emoji' && session?.branding?.logo_value ? (
              <span style={{ fontSize: 28 }}>{session.branding.logo_value}</span>
            ) : session?.branding?.logo_type === 'none' ? null : (
              <span style={{ fontSize: 28 }}>🦀</span>
            )}
            <div>
              <h1 style={{ margin: 0, fontSize: 20, color: session?.branding?.primary_color || '#38bdf8', fontWeight: 700 }}>
                {session?.branding?.header_title ? `${session.branding.header_title} 포털` : 'Sumunjang SSO 사용자 포털'}
              </h1>
              <div style={{ fontSize: 12, color: '#94a3b8' }}>
                {session?.branding?.header_subtitle || 'Agentless 웹 세션 & 크로스 도메인 앱 런처'}
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <button
              className="btn btn-danger"
              onClick={handleLogout}
              style={{ fontSize: 13 }}
            >
              🚪 로그아웃
            </button>
          </div>
        </div>

        {actionMsg && (
          <div
            style={{
              background: 'rgba(56, 189, 248, 0.12)',
              border: '1px solid #0284c7',
              color: '#7dd3fc',
              padding: '10px 14px',
              borderRadius: 8,
              marginBottom: 20,
              fontSize: 13,
            }}
          >
            {actionMsg}
          </div>
        )}

        {/* Profile & Master Session Card */}
        <div
          style={{
            background: '#1e293b',
            border: '1px solid #334155',
            borderRadius: 14,
            padding: 24,
            marginBottom: 24,
            boxShadow: '0 10px 25px rgba(0,0,0,0.3)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
            <div>
              <span
                style={{
                  display: 'inline-block',
                  background: 'rgba(16, 185, 129, 0.2)',
                  color: '#34d399',
                  border: '1px solid #10b981',
                  borderRadius: 999,
                  padding: '3px 10px',
                  fontSize: 12,
                  fontWeight: 600,
                  marginBottom: 8,
                }}
              >
                🟢 중앙 마스터 세션 활성 (Agentless)
              </span>
              <h2 style={{ margin: '4px 0 6px', color: '#f8fafc', fontSize: 22 }}>
                {user.name} ({user.username})
              </h2>
              <div style={{ color: '#94a3b8', fontSize: 13 }}>
                사번: <code>{user.sub}</code> · 부서: {user.department || '-'} · 권한:{' '}
                {(user.roles || []).join(', ')}
              </div>
            </div>

            <div style={{ textAlign: 'right', fontSize: 12, color: '#94a3b8' }}>
              <div>
                세션 ID: <code>{session.session_id ? session.session_id.substring(0, 16) + '...' : '-'}</code>
              </div>
              <div style={{ marginTop: 4 }}>
                남은 세션 시간: <strong>{Math.floor((session.expires_in || 0) / 60)}분</strong>
              </div>
            </div>
          </div>
        </div>

        {/* Available SSO Apps Grid */}
        <h3 style={{ margin: '0 0 16px', color: '#f8fafc', fontSize: 17, display: 'flex', alignItems: 'center', gap: 8 }}>
          <span>🚀</span> SSO 연동 등록 애플리케이션 ({session.available_apps ? session.available_apps.length : 0})
        </h3>

        <div style={{ marginBottom: 20, padding: 14, background: '#1e293b', border: '1px solid #334155', borderRadius: 12 }}>
          <div
            style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', cursor: 'pointer' }}
            onClick={() => setShowSecurity(!showSecurity)}
          >
            <span style={{ fontWeight: 600, color: '#f8fafc' }}>
              🛡️ 내 보안 — 로그인된 기기 {mySessions.length}대 · 최근 활동
            </span>
            <span style={{ color: '#94a3b8', fontSize: 12 }}>{showSecurity ? '접기 ▲' : '펼치기 ▼'}</span>
          </div>
          {showSecurity && (
            <div style={{ marginTop: 12 }}>
              <div style={{ fontSize: 13, color: '#94a3b8', marginBottom: 6 }}>로그인된 기기(세션)</div>
              {mySessions.map((s) => (
                <div
                  key={s.handle}
                  style={{ display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'center', padding: '8px 0', borderTop: '1px solid #334155', fontSize: 13 }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ color: '#f8fafc' }}>
                      {s.current && <span style={{ color: '#34d399', marginRight: 6 }}>● 이 기기</span>}
                      {s.user_agent || '알 수 없는 기기'}
                    </div>
                    <div style={{ color: '#64748b', fontSize: 11 }}>
                      IP {s.ip} · 로그인 {new Date(s.created_at).toLocaleString()} · 마지막 사용 {new Date(s.last_accessed_at).toLocaleString()}
                      {s.apps.length > 0 && <> · 앱: {s.apps.join(', ')}</>}
                    </div>
                  </div>
                  <button className="btn btn-danger btn-sm" style={{ whiteSpace: 'nowrap', flexShrink: 0 }} onClick={() => revokeSession(s)}>
                    로그아웃
                  </button>
                </div>
              ))}
              {mySessions.length > 1 && (
                <button className="btn btn-secondary btn-sm" style={{ marginTop: 8 }} onClick={revokeOthers}>
                  이 기기를 제외하고 모두 로그아웃
                </button>
              )}

              {myDevices.enabled && myDevices.items.length > 0 && (
                <>
                  <div style={{ fontSize: 13, color: '#94a3b8', margin: '16px 0 6px' }}>내 기기 기록 (위험 기반 접근이 기억하는 기기)</div>
                  {myDevices.items.map((d) => (
                    <div key={d.device} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 0', borderTop: '1px solid #334155', fontSize: 13 }}>
                      <span>
                        {d.kind === 'client' ? '앱/클라이언트' : '브라우저'} · 마지막 {new Date(d.last_seen_at).toLocaleString()} · IP {d.last_ip}
                        {d.last_location ? ` · ${d.last_location}` : ''} · {d.logins}회
                      </span>
                      <button className="btn btn-secondary btn-sm" style={{ whiteSpace: 'nowrap', flexShrink: 0 }} onClick={() => forgetDevice(d)}>
                        삭제
                      </button>
                    </div>
                  ))}
                </>
              )}

              <div style={{ fontSize: 13, color: '#94a3b8', margin: '16px 0 6px' }}>최근 활동 (본인 계정)</div>
              {activity.length === 0 && <div style={{ fontSize: 12, color: '#64748b' }}>기록이 없습니다.</div>}
              {activity.map((a, i) => (
                <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderTop: i ? '1px solid #263244' : 'none', fontSize: 12 }}>
                  <span style={{ color: a.event === 'USER_LOGIN_FAIL' || a.event === 'RISK_DENIED' || a.event === 'ACCOUNT_LOCKED' ? '#f87171' : '#cbd5e1' }}>{a.label}</span>
                  <span style={{ color: '#64748b' }}>{a.at}</span>
                </div>
              ))}
              <div style={{ fontSize: 11, color: '#64748b', marginTop: 8 }}>
                본인이 하지 않은 로그인이나 변경이 보이면 모든 기기에서 로그아웃한 뒤 비밀번호를 바꾸고 관리자에게 알려주세요.
              </div>
            </div>
          )}
        </div>

        {consents.length > 0 && (
          <div style={{ marginBottom: 20, padding: 14, background: '#1e293b', border: '1px solid #334155', borderRadius: 12 }}>
            <div style={{ fontWeight: 600, marginBottom: 8, color: '#f8fafc' }}>🔐 허용한 앱 ({consents.length})</div>
            {consents.map((c) => (
              <div key={c.client_id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 0', fontSize: 13 }}>
                <span>
                  {c.app_name} <span style={{ color: '#64748b', fontSize: 11 }}>{c.scopes.join(' ')}</span>
                </span>
                <button className="btn btn-danger btn-sm" onClick={() => revokeConsent(c)}>철회</button>
              </div>
            ))}
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(270px, 1fr))', gap: 16 }}>
          {(session.available_apps || []).map((app) => (
            <div
              key={app.client_id}
              style={{
                background: '#1e293b',
                border: '1px solid #334155',
                borderRadius: 12,
                padding: 20,
                display: 'flex',
                flexDirection: 'column',
                justifyContent: 'space-between',
              }}
            >
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <span
                    style={{
                      fontSize: 11,
                      fontWeight: 600,
                      padding: '2px 8px',
                      borderRadius: 4,
                      background: app.app_type === 'web' ? '#0369a1' : '#4338ca',
                      color: 'white',
                      textTransform: 'uppercase',
                    }}
                  >
                    {app.app_type}
                  </span>
                  <code style={{ fontSize: 11, color: '#64748b' }}>{app.client_id}</code>
                </div>
                <h4 style={{ margin: '4px 0 6px', color: '#f8fafc', fontSize: 16 }}>
                  {app.app_name}
                </h4>
                <p style={{ margin: 0, color: '#94a3b8', fontSize: 12, lineHeight: 1.5, minHeight: 36 }}>
                  {app.description || 'SSO 인증 연동 애플리케이션'}
                </p>
              </div>

              <div style={{ marginTop: 16, paddingTop: 12, borderTop: '1px solid #334155' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: '100%', padding: '9px', fontSize: 13 }}
                  onClick={() => handleLaunchApp(app)}
                  disabled={ticketLoading}
                >
                  🌐 원클릭 SSO 실행
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
