// Operator session handling. The API issues an expiring JWT on login; it is kept
// in localStorage (with its expiry) and sent as a Bearer token on every request.

const TOKEN_KEY = "phantommesh.token";
const USER_KEY = "phantommesh.user";
const EXPIRES_KEY = "phantommesh.expires";

export const AUTH_CHANGED_EVENT = "phantommesh:auth-changed";

function storage(): Storage | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function getToken(): string | null {
  const s = storage();
  if (!s) return null;
  const token = s.getItem(TOKEN_KEY);
  const expires = s.getItem(EXPIRES_KEY);
  if (!token) return null;
  if (expires && Date.parse(expires) <= Date.now()) {
    clearSession();
    return null;
  }
  return token;
}

export function getUser(): string | null {
  return storage()?.getItem(USER_KEY) ?? null;
}

export function setSession(token: string, user: string, expiresAt: string) {
  const s = storage();
  if (!s) return;
  s.setItem(TOKEN_KEY, token);
  s.setItem(USER_KEY, user);
  s.setItem(EXPIRES_KEY, expiresAt);
  window.dispatchEvent(new Event(AUTH_CHANGED_EVENT));
}

export function clearSession() {
  const s = storage();
  if (!s) return;
  s.removeItem(TOKEN_KEY);
  s.removeItem(USER_KEY);
  s.removeItem(EXPIRES_KEY);
  window.dispatchEvent(new Event(AUTH_CHANGED_EVENT));
}

export function isAuthenticated(): boolean {
  return getToken() !== null;
}

/** Sends the user to the login page, remembering where they were. */
export function redirectToLogin() {
  if (typeof window === "undefined") return;
  const here = window.location.pathname + window.location.search;
  if (window.location.pathname.startsWith("/login")) return;
  window.location.href = `/login?next=${encodeURIComponent(here)}`;
}
