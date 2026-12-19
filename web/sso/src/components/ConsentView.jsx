import React, { useEffect, useState } from 'react';

/** `/sso/consent?client_id=…&redirect_uri=…` — approve or deny what a third-party app receives. */
export default function ConsentView() {
  const params = new URLSearchParams(window.location.search);
  const resume = {
    client_id: params.get('client_id') || '',
    redirect_uri: params.get('redirect_uri') || undefined,
    state: params.get('state') || undefined,
    code_challenge: params.get('code_challenge') || undefined,
    code_challenge_method: params.get('code_challenge_method') || undefined,
    nonce: params.get('nonce') || undefined,
  };
  const [info, setInfo] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const q = new URLSearchParams({ client_id: resume.client_id });
    if (resume.redirect_uri) q.set('redirect_uri', resume.redirect_uri);
    fetch(`/oauth2/v1/consent/info?${q}`, { credentials: 'include' }).then(async (r) => {
      const d = await r.json();
      if (r.status === 401) {
        // not signed in: log in first, then come back here
        window.location.href = `/sso/login?return_to=${encodeURIComponent(window.location.pathname + window.location.search)}`;
        return;
      }
      if (!r.ok) setError(d.error_description || '요청을 확인할 수 없습니다.');
      else setInfo(d);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const decide = async (approve) => {
    setBusy(true);
    setError('');
    try {
      const r = await fetch('/oauth2/v1/consent/decision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ ...resume, approve }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error_description || '처리하지 못했습니다.');
      if (d.redirect) window.location.href = d.redirect;
      else setError('거부했습니다. 이 창을 닫아도 됩니다.');
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
  };

  return (
    <div className="login-wrapper">
      <div className="login-card" style={{ maxWidth: 460, width: '100%', padding: 32 }}>
        <h2 style={{ marginTop: 0, textAlign: 'center' }}>앱 접근 승인</h2>
        {error && <div style={{ color: '#f87171', fontSize: 13, marginBottom: 12 }}>{error}</div>}
        {!info && !error && <div style={{ color: '#94a3b8' }}>불러오는 중...</div>}
        {info && (
          <>
            <p style={{ fontSize: 14, lineHeight: 1.6 }}>
              <strong>{info.app_name}</strong>
              {info.redirect_host ? <span style={{ color: '#94a3b8' }}> ({info.redirect_host})</span> : null}이(가){' '}
              <strong>{info.user.name}</strong>님의 계정으로 아래 정보를 받으려고 합니다.
            </p>
            {info.description && <p style={{ fontSize: 12, color: '#94a3b8' }}>{info.description}</p>}
            <ul style={{ fontSize: 13, lineHeight: 1.9, paddingLeft: 18 }}>
              {info.scopes.map((s) => (
                <li key={s.scope}>
                  {s.description} <code style={{ color: '#64748b', fontSize: 11 }}>{s.scope}</code>
                </li>
              ))}
            </ul>
            <p style={{ fontSize: 12, color: '#94a3b8' }}>
              신뢰하는 앱인지 확인하세요. 승인은 포털의 "허용한 앱"에서 언제든 철회할 수 있습니다.
            </p>
            <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
              <button className="btn btn-secondary" style={{ flex: 1, padding: 11 }} disabled={busy} onClick={() => decide(false)}>
                거부
              </button>
              <button className="btn btn-primary" style={{ flex: 1, padding: 11 }} disabled={busy} onClick={() => decide(true)}>
                승인
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
