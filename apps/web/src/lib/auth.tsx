"use client";

import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  useRef,
  type ReactNode,
} from "react";
import { useRouter } from "next/navigation";
import { api } from "./api";
import { ApiError } from "./errors";
import { leaveSession, mayLeave } from "./leaveGuard";
import { readClaims, refreshDelay } from "./refreshDelay";
import { LEASE_MS, refreshWithPromptRetry, waitForNewToken, withRefreshLock } from "./refreshLock";
import { SESSION_ENDED_EVENT } from "./sessionEnd";
import { currentSignOutGeneration, noteSignOut } from "./sessionRenewal";

interface AuthUser {
  id: string;
  email: string;
  full_name: string;
  role: string;
}

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  /** Set when the session could not be *checked* — distinct from `user: null`,
   *  which means the session was checked and there isn't one. */
  authError: string | null;
  retryAuth: () => void;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, full_name: string) => Promise<void>;
  logout: () => void;
  /** Whether signing out is a thing this deployment can do at all.
   *
   *  Under `NEXT_PUBLIC_AUTH_DISABLED` the handler below is an explicit no-op,
   *  and the header still drew the button: pressing it left you on the same
   *  page, as the same user, with nothing said. A control that is offered and
   *  silently does nothing is worse than an absent one, so the header asks
   *  first. */
  canSignOut: boolean;
}

/**
 * Did this failure actually mean "your session is not valid"?
 *
 * `ApiClient` throws exactly this message on a 401 (and on the 403 the backend
 * returns for a missing credential); everything else — a connection refusal, a
 * CORS rejection, a 500, a timeout — arrives as some other Error. Treating the
 * two alike is how a thirty-second backend restart used to log every open tab
 * out and destroy its refresh token, and it is also what turned a mocked-CORS
 * preflight failure in the WebKit E2E run into an unexplained bounce to /login.
 */
function isSessionRejection(error: unknown): boolean {
  return error instanceof Error && error.message === "Unauthorized";
}

/** The API answered and said no (a deactivated account), as opposed to an
 *  outage, a timeout or a rate limit, which say nothing about the session. */
function isRefusal(error: unknown): boolean {
  return (
    error instanceof ApiError && error.status >= 400 && error.status < 500 && ![408, 429].includes(error.status)
  );
}

const AuthContext = createContext<AuthContextValue | null>(null);

/* ── Auth bypass (local dev) ───────────────────────────── */

const AUTH_DISABLED =
  process.env.NEXT_PUBLIC_AUTH_DISABLED === "true" ||
  process.env.NEXT_PUBLIC_AUTH_DISABLED === "1";

const DEV_USER: AuthUser = {
  id: "00000000-0000-0000-0000-000000000001",
  email: "dev@local",
  full_name: "Dev User",
  role: "admin",
};

/**
 * Refresh exactly once across every open tab.
 *
 * The timer is per-mounted-AuthProvider, so N tabs wake up at roughly the same
 * moment. The refresh token itself now lives in an HttpOnly cookie the browser
 * cannot read, so `POST /auth/refresh` needs no body and always uses whatever
 * cookie the browser attaches — but the backend still rotates it, and if two
 * tabs both fire, the loser's request is answered from the same cookie the
 * winner already consumed and can come back 401. That used to call
 * `onFailure` → `logout()` → a hard redirect, so opening the app in a second
 * tab could sign you out of the first.
 *
 * Three guards, because each alone leaves a hole:
 *  - `withRefreshLock` serialises the tabs: a Web Lock where the browser has
 *    them, a localStorage lease where it does not (a plain-HTTP deployment is
 *    no secure context, so `navigator.locks` is absent there, and the tabs
 *    used to race into the backend's reuse detection, which revokes every
 *    session of the account);
 *  - inside the lock the access token is re-read from localStorage, so a tab
 *    that queued behind the winner sees the rotated value and stands down
 *    rather than firing a refresh the cookie can no longer honour; and
 *  - a refused refresh leaves the stored token alone (`api.refresh` does not
 *    go through the 401-clearing path) and, outside the lock, waits briefly
 *    for another tab's new token (`waitForNewToken`): the refusal was then
 *    this tab losing a race (the backend answers a second use from the same
 *    client inside its grace window with a 401 and revokes nothing), so the
 *    new token is adopted instead of signing out.
 */
async function runRefresh(
  scheduledWith: string,
  onSuccess: (access: string) => void,
  onAlreadyRefreshed: (access: string) => void,
  signal?: AbortSignal
): Promise<unknown> {
  const current = localStorage.getItem("access_token");
  if (!current) return null;
  if (current !== scheduledWith) {
    // Another tab got there first. Adopt its token and re-arm.
    onAlreadyRefreshed(current);
    return null;
  }
  const generation = currentSignOutGeneration();
  try {
    const tokens = await api.refresh(signal);
    // Signed out while the refresh was in flight: store nothing.
    if (generation !== currentSignOutGeneration()) return null;
    localStorage.setItem("access_token", tokens.access_token);
    onSuccess(tokens.access_token);
    return null;
  } catch (err) {
    return err;
  }
}

async function refreshOnce(
  scheduledWith: string,
  onSuccess: (access: string) => void,
  onFailure: (error: unknown) => void,
  onAlreadyRefreshed: (access: string) => void
): Promise<void> {
  // A transport failure (aborted, network down; anything that is not an API
  // answer) is retried once at once, inside the server's grace window, before
  // the normal schedule and its floor take over (`refreshWithPromptRetry`).
  const failed = await refreshWithPromptRetry(
    (signal) => runRefresh(scheduledWith, onSuccess, onAlreadyRefreshed, signal),
    (error) => !(error instanceof ApiError)
  );
  if (!failed) return;
  // Waited for outside the lock, so the tab that won can finish under it.
  const fresh = isSessionRejection(failed) ? await waitForNewToken(scheduledWith) : null;
  if (fresh) onAlreadyRefreshed(fresh);
  else onFailure(failed);
}

function scheduleRefresh(
  accessToken: string,
  fresh: boolean,
  onSuccess: (access: string) => void,
  onFailure: (error: unknown) => void,
  onAlreadyRefreshed: (access: string) => void
): ReturnType<typeof setTimeout> {
  return setTimeout(() => {
    void refreshOnce(accessToken, onSuccess, onFailure, onAlreadyRefreshed);
  }, refreshDelay(accessToken, Date.now(), fresh));
}

/** How long a sign-out waits for the server: the longest another tab can hold
 *  the refresh lock, and one request of its own. */
const SIGN_OUT_WAIT_MS = 2 * LEASE_MS;

/* ── Provider ──────────────────────────────────────────── */

export function AuthProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [user, setUser] = useState<AuthUser | null>(AUTH_DISABLED ? DEV_USER : null);
  const [loading, setLoading] = useState(!AUTH_DISABLED);
  const [authError, setAuthError] = useState<string | null>(null);
  /** The check failed because the API said no, not because nothing answered. */
  const [authRefused, setAuthRefused] = useState(false);
  /** Said in place of every page while this one is on its way out. */
  const [leaving, setLeaving] = useState<string | null>(null);
  /** The same, for what answers while the next document loads: the page is
   *  left once, and nothing here touches the stored token any more. */
  const leavingRef = useRef(false);
  /** Whose session this tab shows, from the token it was last armed with. */
  const accountRef = useRef<string | null>(null);
  const signedInRef = useRef(false);
  const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Cycle-break refs so
  // ``startRefreshTimer``, ``followToken`` and ``signOut`` can reference one another
  // without tripping React Compiler's access-before-declared rule.
  // Both functions are declared once; the refs are populated by the
  // mount-time effect below and reused by every subsequent call.
  const followTokenRef = useRef<((token: string, fresh: boolean) => void) | null>(null);
  const signOutRef = useRef<(() => void) | null>(null);

  const clearRefreshTimer = useCallback(() => {
    if (refreshTimerRef.current) {
      clearTimeout(refreshTimerRef.current);
      refreshTimerRef.current = null;
    }
  }, []);

  const startRefreshTimer = useCallback(
    (accessToken: string, fresh: boolean) => {
      clearRefreshTimer();
      accountRef.current = readClaims(accessToken).sub;
      refreshTimerRef.current = scheduleRefresh(
        accessToken,
        fresh,
        // Re-arm through the ref so this always reaches the latest closure (a
        // future dep change on startRefreshTimer would otherwise leave the call
        // site bound to the original).
        (access) => followTokenRef.current?.(access, true),
        (err) => {
          // Only a *rejected* credential ends the session. A connection
          // failure or a 500 says nothing about the token — signing out there
          // turned every backend blip into a forced logout. Re-arm instead;
          // the delay floors at 5 s once the token's expiry has passed, so
          // this retries until the API answers or genuinely refuses.
          if (isSessionRejection(err)) signOutRef.current?.();
          else followTokenRef.current?.(accessToken, false);
        },
        // Another tab refreshed first: adopt its token and re-arm on that.
        (access) => followTokenRef.current?.(access, true),
      );
    },
    [clearRefreshTimer]
  );

  /** Go on with a token this tab did not sign in for: the same account's is
   *  adopted, and another account's page is loaded from nothing. */
  const followToken = useCallback(
    (accessToken: string, fresh: boolean) => {
      if (leavingRef.current) return;
      const shown = accountRef.current;
      if (shown === null || shown === readClaims(accessToken).sub) {
        startRefreshTimer(accessToken, fresh);
        return;
      }
      clearRefreshTimer();
      // Renewals under way belong to the account that left.
      noteSignOut();
      setLeaving("Another account signed in. Loading its page…");
      leavingRef.current = true;
      leaveSession();
    },
    [clearRefreshTimer, startRefreshTimer]
  );

  const fetchUser = useCallback(async () => {
    const token = localStorage.getItem("access_token");
    if (!token) {
      setLoading(false);
      return;
    }
    setAuthError(null);
    try {
      const me = await api.getMe();
      if (leavingRef.current) return;
      // The session may have ended or changed hands while this was asked.
      const now = localStorage.getItem("access_token");
      if (now && readClaims(now).sub === readClaims(token).sub) setUser(me);
      else if (now) followToken(now, true);
      else accountRef.current = null;
    } catch (err) {
      if (leavingRef.current) return;
      if (isSessionRejection(err)) {
        const now = localStorage.getItem("access_token");
        if (now !== null && now !== token) {
          // Refused was the token asked with, and another is stored since.
          clearRefreshTimer();
          setLeaving("The session changed. Loading the page again…");
          leavingRef.current = true;
          leaveSession();
          return;
        }
        // The server looked at the credential and refused it. Clearing is
        // correct; the guard effect below then sends the user to /login.
        localStorage.removeItem("access_token");
        accountRef.current = null;
        setUser(null);
      } else {
        // We never got an answer. The session may well still be valid, so keep
        // the tokens and say what happened instead of silently signing out.
        setAuthError(
          err instanceof Error ? err.message : "Could not reach the server"
        );
        setAuthRefused(isRefusal(err));
      }
    } finally {
      setLoading(false);
    }
  }, [clearRefreshTimer, followToken]);

  const retryAuth = useCallback(() => {
    setLoading(true);
    setAuthError(null);
    void fetchUser();
  }, [fetchUser]);

  useEffect(() => {
    if (AUTH_DISABLED) return;
    // Mount-time session hydration. fetchUser
    // sets ``user`` + ``loading`` based on the result of an async API
    // call; there is no derived-state alternative because the value
    // depends on server-side session state, not props.
    fetchUser();
    const accessToken = localStorage.getItem("access_token");
    if (accessToken) {
      startRefreshTimer(accessToken, false);
    }
    return () => clearRefreshTimer();
  }, [fetchUser, startRefreshTimer, clearRefreshTimer]);

  useEffect(() => {
    signedInRef.current = user !== null;
  }, [user]);

  /* The session is the browser's, not this tab's: what another tab, or a
   * request the API refused for good, does to it is followed here. */
  useEffect(() => {
    if (AUTH_DISABLED) return;
    const end = () => {
      if (leavingRef.current || !signedInRef.current) return;
      clearRefreshTimer();
      noteSignOut();
      setLeaving("Signed out. Opening the sign-in page…");
      leavingRef.current = true;
      leaveSession("/login");
    };
    const onStorage = (event: StorageEvent) => {
      // `key` is null when the whole storage was cleared.
      if (event.key !== null && event.key !== "access_token") return;
      const token = event.key === null ? null : event.newValue;
      if (!token) end();
      // A tab with no session of its own has nothing to follow.
      else if (accountRef.current !== null) followToken(token, true);
    };
    // Back can restore this page as it was left, with nothing on it but why.
    const onPageShow = (event: PageTransitionEvent) => {
      if (event.persisted && leavingRef.current) leaveSession();
    };
    window.addEventListener("storage", onStorage);
    window.addEventListener(SESSION_ENDED_EVENT, end);
    window.addEventListener("pageshow", onPageShow);
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener(SESSION_ENDED_EVENT, end);
      window.removeEventListener("pageshow", onPageShow);
    };
  }, [clearRefreshTimer, followToken]);

  useEffect(() => {
    if (AUTH_DISABLED) return;
    // `authError` means the check never completed, so `user === null` carries no
    // information about the session. Redirecting here would present a login
    // screen as the diagnosis for what is really a server outage — and, worse,
    // it looks identical to a genuine expiry, so nobody reports the outage.
    if (authError) return;
    // A full load is under way already, to /login or to another account's page.
    if (leaving !== null) return;
    if (!loading && user === null) {
      router.push("/login");
    }
  }, [loading, user, authError, leaving, router]);

  const login = async (email: string, password: string) => {
    if (AUTH_DISABLED) {
      setUser(DEV_USER);
      return;
    }
    const tokens = await api.login(email, password);
    localStorage.setItem("access_token", tokens.access_token);
    startRefreshTimer(tokens.access_token, true);
    await fetchUser();
  };

  const register = async (email: string, password: string, full_name: string) => {
    if (AUTH_DISABLED) {
      setUser(DEV_USER);
      return;
    }
    await api.register(email, password, full_name);
    await login(email, password);
  };

  const signOut = useCallback(async () => {
    if (AUTH_DISABLED) {
      // Auth is disabled — logout is a no-op; keep the dev user logged in.
      return;
    }
    if (leavingRef.current) return;
    clearRefreshTimer();
    // A renewal still running must not store its token after this.
    noteSignOut();
    // Out here at once, in this tab and (through `storage`) in every other.
    localStorage.removeItem("access_token");
    setLeaving("Signing out…");
    // From here on, so that no refused request loads /login ahead of the
    // server's sign-out below.
    leavingRef.current = true;
    // The refresh cookie is HttpOnly, so only the server can clear it; a
    // failed request here (offline, server down) must still sign the user
    // out locally, hence the swallow rather than a rethrow. Under the refresh
    // lock, so another tab's refresh cannot set a new cookie after it, and
    // bounded by the lock's lease, so a server that never answers cannot keep
    // the page here.
    await Promise.race([
      withRefreshLock((signal) => api.logout(signal)).catch(() => undefined),
      new Promise((resolve) => setTimeout(resolve, SIGN_OUT_WAIT_MS)),
    ]);
    leaveSession("/login");
  }, [clearRefreshTimer]);

  /** Signing out by the reader's own hand, which asks about unsaved edits. */
  const logout = useCallback(() => {
    if (mayLeave("/login")) void signOut();
  }, [signOut]);

  // Sync the cycle-break refs
  // after both functions are constructed. Runs once per render so
  // ``startRefreshTimer``'s closures always invoke the current
  // ``signOut`` / ``followToken`` rather than stale captures.
  useEffect(() => {
    followTokenRef.current = followToken;
    signOutRef.current = signOut;
  }, [followToken, signOut]);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        authError,
        retryAuth,
        login,
        register,
        logout,
        canSignOut: !AUTH_DISABLED,
      }}
    >
      {leaving !== null ? (
        <p role="status" className="min-h-screen flex items-center justify-center text-sm text-text-secondary">
          {leaving}
        </p>
      ) : authError ? (
        <SessionCheckFailed error={authError} refused={authRefused} onRetry={retryAuth} onSignOut={logout} />
      ) : (
        children
      )}
    </AuthContext.Provider>
  );
}

/**
 * Shown when the session could not be verified.
 *
 * Deliberately replaces `children` rather than sitting above them: with `user`
 * null but the session possibly fine, every page below would render its
 * signed-out shape and fire its own doomed requests, producing a screenful of
 * unrelated errors instead of the one that matters.
 */
function SessionCheckFailed({
  error,
  refused,
  onRetry,
  onSignOut,
}: {
  error: string;
  /** The API answered, and `error` is its answer. */
  refused: boolean;
  onRetry: () => void;
  onSignOut: () => void;
}) {
  return (
    <div
      role="alert"
      className="min-h-screen flex items-center justify-center p-6"
    >
      <div className="max-w-md w-full bg-bg-surface border border-status-red/20 rounded p-5 space-y-3">
        <h1 className="text-sm font-medium text-status-red">
          {refused ? "The server refused this session" : "Could not reach the server"}
        </h1>
        {refused ? (
          <p className="text-sm text-text-muted leading-relaxed">{error}</p>
        ) : (
          <>
            <p className="text-sm text-text-muted leading-relaxed">
              Your session could not be verified because the API did not respond.
              You have <strong>not</strong> been signed out — this is a connection
              problem, not an expired login.
            </p>
            <p className="text-xs text-text-muted font-mono break-all">{error}</p>
          </>
        )}
        <button
          type="button"
          onClick={onRetry}
          className="text-sm px-3 py-1.5 border border-border rounded hover:bg-bg-surface"
        >
          Try again
        </button>
        {refused && (
          <button
            type="button"
            onClick={onSignOut}
            className="ml-2 text-sm px-3 py-1.5 border border-border rounded hover:bg-bg-surface"
          >
            Sign out
          </button>
        )}
      </div>
    </div>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
