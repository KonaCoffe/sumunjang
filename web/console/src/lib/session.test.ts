import { describe, expect, it } from 'vitest';
import { returnTo } from './session.svelte';

describe('returnTo', () => {
  it('같은 출처 경로만 받는다', () => {
    expect(returnTo('?return_to=%2Fsaml%2Fsso%3Fx%3D1')).toBe('/saml/sso?x=1');
    for (const bad of ['', '?return_to=https%3A%2F%2Fevil.example', '?return_to=%2F%2Fevil.example', '?return_to=%2F%5Cevil', '?return_to=javascript%3Aalert(1)', '?return_to=%2Fa%0Ab']) {
      expect(returnTo(bad), bad).toBeNull();
    }
  });
});
