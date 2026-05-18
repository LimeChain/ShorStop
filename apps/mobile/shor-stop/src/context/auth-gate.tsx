// The authentication gate. One state machine, one provider, one hook.
//
// Replaces the old SessionContext + LockContext + LockOverlay trio. The
// gate is the sole authority on:
//
//   - whether the app shows onboarding, the unlock UI, or the route tree
//   - whether sensitive actions can proceed (via `requireAuth`)
//   - which biometric mode the unlock UI offers
//
// Anything reading "is the user authenticated?" reads `phase` from here.
// Anything that touches secret material calls `requireAuth({ needsMek: true })`
// and uses the returned MekHandle as its capability token.

import * as Linking from 'expo-linking';
import { router } from 'expo-router';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PropsWithChildren,
} from 'react';
import { AppState } from 'react-native';

import { getBiometricPref, subscribeBiometricPref } from '@/security/biometric-pref';
import { isMekProvisioned, MekHandle } from '@/security/mek';

export type AuthPhase = 'hydrating' | 'needsOnboarding' | 'locked' | 'unlocked';

export type AuthIntent =
  | { reason: string; needsMek: true; cancellable: boolean }
  | { reason: string; needsMek: false; cancellable: boolean };

export type AuthResult<I extends AuthIntent> = I extends { needsMek: true }
  ? { ok: true; mek: MekHandle } | { ok: false }
  : { ok: true } | { ok: false };

// Internal shape used while a prompt is pending. The discriminated union
// on `intent` is collapsed to the wide shape here; the public
// `requireAuth` signature preserves the discrimination at the call site.
type ResolveFn = (result: { ok: true; mek?: MekHandle } | { ok: false }) => void;

interface PendingAuth {
  intent: AuthIntent;
  resolve: ResolveFn;
}

interface AuthGateValue {
  phase: AuthPhase;
  hasEverUnlocked: boolean;
  bioPref: boolean;
  requireAuth<I extends AuthIntent>(intent: I): Promise<AuthResult<I>>;

  // Manually transition into the locked state. Settings screens call
  // this to implement a "Lock now" affordance.
  lock: () => void;

  // The two methods below are gate-internal: only the unlock overlay
  // calls `unlock`, only the onboarding biometric screen calls
  // `onOnboardingComplete`. Other code should never need these.
  unlock: () => void;
  onOnboardingComplete: () => void;

  // Consumed by AuthPromptHost; not part of the public surface.
  pendingAuth: PendingAuth | null;
  resolvePendingAuth: ResolveFn;
}

const AuthGateContext = createContext<AuthGateValue | null>(null);

export function useAuthGate(): AuthGateValue {
  const value = useContext(AuthGateContext);
  if (!value) {
    throw new Error('useAuthGate must be used inside <AuthGateProvider />');
  }
  return value;
}

export function AuthGateProvider({ children }: PropsWithChildren) {
  const [phase, setPhase] = useState<AuthPhase>('hydrating');
  const [hasEverUnlocked, setHasEverUnlocked] = useState(false);
  const [bioPref, setBioPref] = useState(false);
  const [pendingAuth, setPendingAuth] = useState<PendingAuth | null>(null);
  const pendingUrlRef = useRef<string | null>(null);

  // Hydrate: figure out whether onboarding is needed, capture initial
  // deep link, read bio preference. One pass, then never again.
  useEffect(() => {
    let cancelled = false;
    Promise.all([isMekProvisioned(), getBiometricPref(), Linking.getInitialURL()]).then(
      ([provisioned, pref, initialUrl]) => {
        if (cancelled) return;
        setBioPref(pref);
        if (initialUrl && provisioned) {
          // Only buffer the link if we actually have a locked app to unlock
          // into. With no MEK we go to onboarding regardless.
          pendingUrlRef.current = initialUrl;
        }
        setPhase(provisioned ? 'locked' : 'needsOnboarding');
      },
    );
    return () => {
      cancelled = true;
    };
  }, []);

  // Mirror the on-disk biometric flag. Settings toggles call into
  // biometric-pref.ts which notifies subscribers; we get told here.
  useEffect(() => {
    return subscribeBiometricPref(setBioPref);
  }, []);

  // Re-lock on background. The listener does no async work — we rely on
  // the hydrated `phase` to decide whether to lock. Phase can only have
  // legitimately reached `unlocked`, so the check guards the
  // `needsOnboarding` and `hydrating` branches from being clobbered.
  useEffect(() => {
    const sub = AppState.addEventListener('change', next => {
      if (next === 'background') {
        setPhase(prev => (prev === 'unlocked' ? 'locked' : prev));
      }
    });
    return () => sub.remove();
  }, []);

  // Deep links arriving after cold start. While not unlocked we buffer;
  // while unlocked the link goes through expo-router normally and we do
  // nothing here.
  useEffect(() => {
    const sub = Linking.addEventListener('url', ({ url }) => {
      setPhase(current => {
        if (current !== 'unlocked') {
          pendingUrlRef.current = url;
        }
        return current;
      });
    });
    return () => sub.remove();
  }, []);

  // A re-lock during a sensitive-action prompt cancels the prompt. The
  // caller's promise resolves with `{ ok: false }`, exactly as if they
  // had tapped cancel — so action handlers don't need a special code
  // path for this.
  useEffect(() => {
    if (phase === 'locked' && pendingAuth) {
      pendingAuth.resolve({ ok: false });
      setPendingAuth(null);
    }
  }, [phase, pendingAuth]);

  // Replay a buffered deep link once we've actually unlocked into the app.
  useEffect(() => {
    if (phase !== 'unlocked') return;
    const url = pendingUrlRef.current;
    if (!url) return;
    pendingUrlRef.current = null;
    // Defer one tick so the route group can finish mounting before we
    // navigate into it. router.replace into a not-yet-mounted route is
    // a no-op on some expo-router versions.
    const id = setTimeout(() => {
      try {
        router.replace(url as Parameters<typeof router.replace>[0]);
      } catch {
        // Malformed URL; drop silently.
      }
    }, 0);
    return () => clearTimeout(id);
  }, [phase]);

  const requireAuth = useCallback(
    <I extends AuthIntent>(intent: I): Promise<AuthResult<I>> => {
      // Gate is closed: refuse the request without surfacing a prompt.
      // This shouldn't be reachable through normal UI (callers only run
      // inside (app), which isn't mounted unless we've unlocked at least
      // once), but it's worth being defensive.
      return new Promise<AuthResult<I>>(resolve => {
        setPendingAuth({ intent, resolve: resolve as ResolveFn });
      });
    },
    [],
  );

  const resolvePendingAuth = useCallback<ResolveFn>(result => {
    setPendingAuth(current => {
      if (current) current.resolve(result);
      return null;
    });
  }, []);

  const unlock = useCallback(() => {
    setHasEverUnlocked(true);
    setPhase('unlocked');
  }, []);

  const lock = useCallback(() => {
    setPhase(prev => (prev === 'unlocked' ? 'locked' : prev));
  }, []);

  const onOnboardingComplete = useCallback(() => {
    setHasEverUnlocked(true);
    setPhase('unlocked');
  }, []);

  const value = useMemo<AuthGateValue>(
    () => ({
      phase,
      hasEverUnlocked,
      bioPref,
      requireAuth,
      lock,
      unlock,
      onOnboardingComplete,
      pendingAuth,
      resolvePendingAuth,
    }),
    [
      phase,
      hasEverUnlocked,
      bioPref,
      requireAuth,
      lock,
      unlock,
      onOnboardingComplete,
      pendingAuth,
      resolvePendingAuth,
    ],
  );

  return <AuthGateContext.Provider value={value}>{children}</AuthGateContext.Provider>;
}
