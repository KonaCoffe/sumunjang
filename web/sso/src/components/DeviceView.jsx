import React, { useEffect, useState } from 'react';

/** `/sso/device` — enter the code shown by a CLI/TV/tool, check which app it is, approve or deny (RFC 8628). */
export default function DeviceView() {
  const initial = (new URLSearchParams(window.location.search).get('user_code') || '').toUpperCase();
  const [code, setCode] = useState(initial);
  const [info, setInfo] = useState(null);
  const [error, setError] = useState('');
  const [done, setDone] = useState('');
  const [busy, setBusy] = useState(false);

  const lookup = async (c = code) => {
    setBusy(true);
    setError('');
    try {
      const r = await fetch(`/oauth2/v1/device/info?user_code=${encodeURIComponent(c.trim())}`, { credentials: 'include' });
      if (r.status === 401) {
        window.location.href = `/sso/login?return_to=${encodeURIComponent('/sso/device?user_code=' + c.trim())}`;
        return;
      }
      const d = await r.json();
      if (!r.ok) throw new Error(d.error_description || '코드를 확인할 수 없습니다.');
      setInfo(d);
    } catch (e) {
      setInfo(null);
      setError(e.message);
    }
    setBusy(false);
  };

  useEffect(() => {
    if (initial) lookup(initial);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const decide = async (approve) => {
    setBusy(true);
    setError('');
    try {
      const r = await fetch('/oauth2/v1/device/decision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ user_code: code.trim(), approve }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error_description || '처리하지 못했습니다.');
      setDone(approve ? '승인했습니다. 기기로 돌아가세요 — 잠시 뒤 로그인이 완료됩니다.' : '거부했습니다. 이 창을 닫아도 됩니다.');
      setInfo(null);
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
  };

  return (
    <div className="login-wrapper">
      <div className="login-card" style={{ maxWidth: 460, width: '100%', padding: 32 }}>
        <h2 style={{ marginTop: 0, textAlign: 'center' }}>기기 로그인 승인</h2>
        {error && <div style={{ color: '#f87171', fontSize: 13, marginBottom: 12 }}>{error}</div>}
        {done && <div style={{ color: '#34d399', fontSize: 14, textAlign: 'center' }}>{done}</div>}
        {!done && !info && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              lookup();
            }}
          >
            <p style={{ fontSize: 13, color: '#94a3b8' }}>기기(앱·CLI)에 표시된 코드를 입력하세요.</p>
            <input
              type="text"
              value={code}
              onChange={(e) => setCode(e.target.value.toUpperCase())}
              placeholder="ABCD-EFGH"
              autoFocus
              style={{ textAlign: 'center', letterSpacing: 3, fontSize: 18 }}
            />
            <button className="btn btn-primary" style={{ width: '100%', padding: 11, marginTop: 12 }} disabled={busy || !code.trim()}>
              계속
            </button>
          </form>
        )}
        {info && (
          <>
            <p style={{ fontSize: 14, lineHeight: 1.6 }}>
              <strong>{info.app_name}</strong>이(가) <strong>{info.user.name}</strong>님의 계정으로 로그인하려고 합니다. 직접 시작한 요청일 때만
              승인하세요.
            </p>
            {info.description && <p style={{ fontSize: 12, color: '#94a3b8' }}>{info.description}</p>}
            <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 12 }}>
              접근 범위: {info.scopes.map((s) => <code key={s} style={{ marginRight: 6 }}>{s}</code>)}
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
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
