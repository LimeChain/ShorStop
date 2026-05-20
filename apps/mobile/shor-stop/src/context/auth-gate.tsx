// The authentication gate. One state machine, one provider, two hooks.
//
// `useAuthGate()` is the public surface — phase, biometric preference,
// lock, requireAuth. Any (app) screen should use this.
//
// `useAuthGateInternal()` exposes the gate-internal callbacks that
// drive the unlock UI, the sensitive-action prompt, and the onboarding
// completion handshake. Only `UnlockOverlay`, `AuthPromptHost`, and the
// onboarding biometric screen are allowed to import it. Anything inside
// (app) calling this hook is a bug — it can flip the gate to "unlocked"
// without verifying anything.
//
// The split is type-level: useAuthGate's return doesn't include
// `unlock`/`onOnboardingComplete`, so TS won't auto-complete them in
// app code. A future hardening would forbid the internal hook via an
// eslint no-restricted-imports rule from (app)/*.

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

// Discriminated union collapsed; AuthPromptHost branches on
// intent.needsMek when packaging the resolve payload.
type ResolveFn = (result: { ok: true; mek?: MekHandle } | { ok: false }) => void;

interface PendingAuth {
  intent: AuthIntent;
  resolve: ResolveFn;
}

interface AuthGatePublicValue {
  phase: AuthPhase;
  hasEverUnlocked: boolean;
  bioPref: boolean;
  requireAuth<I extends AuthIntent>(intent: I): Promise<AuthResult<I>>;
  // Manually transition into the locked state. Settings screens call
  // this to implement a "Lock now" affordance.
  lock: () => void;
}

interface AuthGateInternalValue {
  // Promoted to 'unlocked' from 'locked'. Called by UnlockOverlay.
  unlock: () => void;
  // Promoted to 'unlocked' from 'needsOnboarding'. Called by the final
  // onboarding screen.
  onOnboardingComplete: () => void;
  pendingAuth: PendingAuth | null;
  // Returns true iff the prompt was still live and the result was
  // delivered to the original requireAuth caller. False means the gate
  // already cancelled the prompt (e.g. due to a re-lock) — the caller
  // of resolvePendingAuth must defensively clean up any owned material.
  resolvePendingAuth: (result: { ok: true; mek?: MekHandle } | { ok: false }) => boolean;
}

interface AuthGateContextValue extends AuthGatePublicValue, AuthGateInternalValue {}

const AuthGateContext = createContext<AuthGateContextValue | null>(null);

function useGateContext(): AuthGateContextValue {
  const value = useContext(AuthGateContext);
  if (!value) {
    throw new Error('useAuthGate must be used inside <AuthGateProvider />');
  }
  return value;
}

export function useAuthGate(): AuthGatePublicValue {
  return useGateContext();
}

export function useAuthGateInternal(): AuthGateInternalValue {
  return useGateContext();
}

export function AuthGateProvider({ children }: PropsWithChildren) {
  const [phase, setPhase] = useState<AuthPhase>('hydrating');
  const phaseRef = useRef<AuthPhase>('hydrating');
  phaseRef.current = phase;

  const [hasEverUnlocked, setHasEverUnlocked] = useState(false);
  const [bioPref, setBioPref] = useState(false);
  const [pendingAuth, setPendingAuthState] = useState<PendingAuth | null>(null);
  // pendingAuth as a ref so the lock-cancel effect and resolvePendingAuth
  // can act on the current value synchronously without racing through
  // React's setter queue.
  const pendingAuthRef = useRef<PendingAuth | null>(null);

  const setPendingAuth = useCallback((next: PendingAuth | null) => {
    pendingAuthRef.current = next;
    setPendingAuthState(next);
  }, []);

  // Hydrate once: figure out whether onboarding is needed and read the
  // biometric preference flag.
  useEffect(() => {
    let cancelled = false;
    Promise.all([isMekProvisioned(), getBiometricPref()]).then(([provisioned, pref]) => {
      if (cancelled) return;
      setBioPref(pref);
      setPhase(provisioned ? 'locked' : 'needsOnboarding');
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // Mirror the on-disk biometric flag.
  useEffect(() => {
    const unsubscribe = subscribeBiometricPref(setBioPref);
    return unsubscribe;
  }, []);

  // Re-lock when returning to the foreground after a true backgrounding.
  // Doing the setPhase on 'active' (rather than on 'background') means
  // React is fully resumed when the Modal presentation is scheduled —
  // a setPhase issued on 'background' races with JS-thread suspension
  // and the Modal can fail to actually present on resume.
  //
  // Only a real 'background' arms the re-lock; 'inactive' alone (which
  // fires for Face ID prompts and other system alerts) does not, so a
  // sensitive-action prompt doesn't trip a spurious re-lock.
  useEffect(() => {
    let wasBackgrounded = false;
    const sub = AppState.addEventListener('change', next => {
      if (next === 'background') {
        wasBackgrounded = true;
      } else if (next === 'active' && wasBackgrounded) {
        wasBackgrounded = false;
        setPhase(prev => (prev === 'unlocked' ? 'locked' : prev));
      }
    });
    return () => sub.remove();
  }, []);

  // A re-lock during a sensitive-action prompt cancels the prompt. The
  // caller's promise resolves with `{ ok: false }`, the same way it
  // would for a user cancel. We use the ref so the resolve fires
  // exactly once across the race with resolvePendingAuth itself.
  useEffect(() => {
    if (phase !== 'locked') return;
    const current = pendingAuthRef.current;
    if (!current) return;
    current.resolve({ ok: false });
    pendingAuthRef.current = null;
    setPendingAuthState(null);
  }, [phase, pendingAuth]);

  const requireAuth = useCallback(
    <I extends AuthIntent>(intent: I): Promise<AuthResult<I>> => {
      // Refuse without surfacing a prompt if the gate isn't open. This
      // shouldn't be reachable in normal UI flow, but it's the safety
      // net for any (app) code that fires on a non-unlocked phase.
      if (phaseRef.current !== 'unlocked') {
        return Promise.resolve({ ok: false } as AuthResult<I>);
      }
      // Refuse a second concurrent request rather than clobber the first
      // caller's pending promise. The Modal can only show one prompt at
      // a time anyway; queuing the second would silently drop the first
      // and orphan any MekHandle it captured.
      if (pendingAuthRef.current) {
        return Promise.resolve({ ok: false } as AuthResult<I>);
      }
      return new Promise<AuthResult<I>>(resolve => {
        setPendingAuth({ intent, resolve: resolve as ResolveFn });
      });
    },
    [setPendingAuth],
  );

  const resolvePendingAuth = useCallback(
    (result: { ok: true; mek?: MekHandle } | { ok: false }): boolean => {
      const current = pendingAuthRef.current;
      if (!current) return false;
      current.resolve(result);
      pendingAuthRef.current = null;
      setPendingAuthState(null);
      return true;
    },
    [],
  );

  // unlock and onOnboardingComplete both gate the hasEverUnlocked flip on
  // a legitimate source phase. Setting hasEverUnlocked unconditionally
  // would let a stray call from a non-locked / non-onboarding state make
  // the (app) stack visible underneath the lock modal.
  const unlock = useCallback(() => {
    if (phaseRef.current !== 'locked') return;
    setHasEverUnlocked(true);
    setPhase('unlocked');
  }, []);

  const lock = useCallback(() => {
    setPhase(prev => (prev === 'unlocked' ? 'locked' : prev));
    router.replace('/home');
  }, []);

  const onOnboardingComplete = useCallback(() => {
    if (phaseRef.current !== 'needsOnboarding') return;
    setHasEverUnlocked(true);
    setPhase('unlocked');
  }, []);

  const value = useMemo<AuthGateContextValue>(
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
