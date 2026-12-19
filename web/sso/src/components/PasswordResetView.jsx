import React, { useState } from 'react';

const box = { maxWidth: 420, margin: '0 auto' };
const msgStyle = (ok) => ({
  background: ok ? 'rgba(52,211,153,0.12)' : 'rgba(239,68,68,0.15)',
  border: `1px solid ${ok ? '#34d399' : '#ef4444'}`,
  color: ok ? '#6ee7b7' : '#f87171',
  padding: '10px 12px',
  borderRadius: 8,
  marginBottom: 14,
  fontSize: 13,
});

/**
 * Self-service password reset.
 * mode 'forgot': ask for a login name / e-mail; the server always answers "accepted".
 * mode 'reset': the link carries the one-time token in the URL fragment (never sent to servers or logs).
 */
export default function PasswordResetView({ mode }) {
  const [identifier, setIdentifier] = useState('');
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [msg, setMsg] = useState(null); // { ok, text }
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  const token = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('token') || '';

  const post = async (url, body) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let data = {};
    try {
      data = await res.json();
    } catch (e) {
      /* empty body */
    }
    return { res, data };
  };

  const submitForgot = async (e) => {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    try {
      const { res, data } = await post('/oauth2/v1/password/forgot', { identifier });
      if (res.ok) {
        setDone(true);
        setMsg({ ok: true, text: data.message || '요청이 접수되었습니다.' });
      } else {
        setMsg({ ok: false, text: data.error_description || '요청을 처리하지 못했습니다.' });
      }
    } catch (err) {
      setMsg({ ok: false, text: err.message });
    } finally {
      setBusy(false);
    }
  };

  const submitReset = async (e) => {
    e.preventDefault();
    setMsg(null);
    if (pw !== pw2) {
      setMsg({ ok: false, text: '새 비밀번호와 확인 비밀번호가 일치하지 않습니다.' });
      return;
    }
    setBusy(true);
    try {
      const { res, data } = await post('/oauth2/v1/password/reset', { token, new_password: pw });
      if (res.ok) {
        setDone(true);
        window.history.replaceState({}, '', '/sso/reset'); // drop the token from the address bar
        setMsg({ ok: true, text: data.message || '비밀번호가 변경되었습니다.' });
      } else {
        setMsg({ ok: false, text: data.error_description || '비밀번호를 변경하지 못했습니다.' });
      }
    } catch (err) {
      setMsg({ ok: false, text: err.message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrapper">
      <div className="login-card" style={box}>
        <h2 style={{ margin: '0 0 10px', color: '#38bdf8', fontSize: 20 }}>
          {mode === 'reset' ? '새 비밀번호 설정' : '비밀번호 찾기'}
        </h2>
        {mode === 'forgot' ? (
          <p style={{ margin: '0 0 14px', fontSize: 13, color: '#cbd5e1', lineHeight: 1.5 }}>
            아이디 또는 등록된 이메일을 입력하면 비밀번호 재설정 안내가 전달됩니다. 계정 존재 여부와 관계없이 같은
            안내가 표시됩니다.
          </p>
        ) : (
          <p style={{ margin: '0 0 14px', fontSize: 13, color: '#cbd5e1', lineHeight: 1.5 }}>
            새 비밀번호를 입력하세요. 변경하면 기존 로그인 세션과 토큰은 모두 종료됩니다.
          </p>
        )}

        {msg && <div style={msgStyle(msg.ok)}>{msg.text}</div>}

        {!done && mode === 'forgot' && (
          <form onSubmit={submitForgot}>
            <div className="form-group">
              <label>아이디 또는 이메일</label>
              <input type="text" value={identifier} onChange={(e) => setIdentifier(e.target.value)} autoFocus required />
            </div>
            <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: 11 }} disabled={busy}>
              재설정 안내 받기
            </button>
          </form>
        )}

        {!done && mode === 'reset' && !token && (
          <div style={msgStyle(false)}>재설정 링크가 올바르지 않습니다. 안내 메일의 링크를 다시 열어 주세요.</div>
        )}

        {!done && mode === 'reset' && token && (
          <form onSubmit={submitReset}>
            <div className="form-group">
              <label>새 비밀번호</label>
              <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus required />
            </div>
            <div className="form-group">
              <label>새 비밀번호 확인</label>
              <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} required />
            </div>
            <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: 11 }} disabled={busy}>
              비밀번호 변경
            </button>
          </form>
        )}

        <div style={{ marginTop: 18, fontSize: 12, textAlign: 'center' }}>
          <a href="/sso/login" style={{ color: '#38bdf8', textDecoration: 'none' }}>
            ← 로그인으로 돌아가기
          </a>
        </div>
      </div>
    </div>
  );
}
