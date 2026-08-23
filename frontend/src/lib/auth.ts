import Cookies from 'js-cookie';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

export async function login(username: string, password: string) {
  const res = await fetch(`${API_BASE}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    throw new Error(data?.detail || 'Invalid username or password');
  }
  return res.json();
}

export async function verifyMfa(username: string, totp_code: string) {
  const res = await fetch(`${API_BASE}/api/auth/verify-mfa`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, totp_code }),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    throw new Error(data?.detail || 'Invalid MFA code');
  }
  const data = await res.json();
  
  // Set cookie for 8 hours (expiration matches backend)
  Cookies.set('aegis_token', data.access_token, { expires: 8 / 24, path: '/' });
  return data;
}

export async function getMfaSetup(username: string) {
  const res = await fetch(`${API_BASE}/api/auth/setup-mfa?username=${username}`);
  if (!res.ok) throw new Error('Failed to fetch MFA setup');
  return res.json();
}

export function logout() {
  Cookies.remove('aegis_token', { path: '/' });
  window.location.href = '/login';
}
