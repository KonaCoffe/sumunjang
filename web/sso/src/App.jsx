import React, { useEffect, useState } from 'react';
import PasswordResetView from './components/PasswordResetView';
import SsoUserLoginView from './components/SsoUserLoginView';
import SsoUserPortalView from './components/SsoUserPortalView';
import ConsentView from './components/ConsentView';
import DeviceView from './components/DeviceView';

// 사용자용 SSO 화면만 그린다(/sso/*). 관리 화면은 웹 콘솔(web/console)이 맡는다.
// 서버(mesh-identity)는 이 묶음을 /sso/login, /sso/portal, /sso/consent, /sso/device, /sso/forgot, /sso/reset에서만 준다.
function getRoute() {
  const p = window.location.pathname;
  if (p === '/sso/portal') return 'sso_portal';
  if (p === '/sso/consent') return 'sso_consent';
  if (p === '/sso/device') return 'sso_device';
  if (p === '/sso/forgot') return 'sso_forgot';
  if (p === '/sso/reset') return 'sso_reset';
  return 'sso_login';
}

export default function App() {
  const [route, setRoute] = useState(getRoute);

  useEffect(() => {
    const onPop = () => setRoute(getRoute());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  if (route === 'sso_forgot') return <PasswordResetView mode="forgot" />;
  if (route === 'sso_reset') return <PasswordResetView mode="reset" />;
  if (route === 'sso_consent') return <ConsentView />;
  if (route === 'sso_device') return <DeviceView />;
  if (route === 'sso_portal') return <SsoUserPortalView />;
  return <SsoUserLoginView />;
}
