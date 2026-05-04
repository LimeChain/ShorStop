import {
  biniusBip32ReferenceChildKey,
  biniusEthAddressReference,
  biniusMnemonicToAddressReference,
  biniusPbkdf2ReferenceSeed,
  biniusProveCheck42,
  biniusProveEthAddress,
  biniusProveHmacSha512,
  biniusProveBip32,
  biniusProveMnemonicToAddress,
  biniusProvePbkdf2,
  biniusProveSha512,
  biniusVerifyCheck42,
  biniusVerifyEthAddress,
  biniusVerifyHmacSha512,
  biniusVerifyBip32,
  biniusVerifyMnemonicToAddress,
  biniusVerifyPbkdf2,
  biniusVerifySha512,
  plonky3ProveFibonacci,
  plonky3VerifyFibonacci,
} from 'mopro-ffi';
import { useState } from 'react';
import { Pressable, ScrollView, Text, View } from 'react-native';

import { useMopro } from '@/context/mopro-context';

type RunResult =
  | { kind: 'idle' }
  | { kind: 'running' }
  | { kind: 'ok'; proveMs: number; verified: boolean; proofBytes: number }
  | { kind: 'error'; message: string };

const FIB_STEPS = 64;

// BabyBear's modulus = 2^31 - 2^27 + 1.
const BABYBEAR_PRIME = 2013265921n;

// Replicates the adapter's trace: width-2 with start (0, 1), recurrence
// next.left = cur.right, next.right = cur.left + cur.right (mod p).
// The "final" the adapter commits is rows[n-1].right, which equals
// F(n) mod p (standard 1-indexed Fibonacci).
function expectedFibonacciFinal(steps: number): number {
  let previous = 0n;
  let current = 1n;
  for (let i = 0; i < steps - 1; i++) {
    const next = (previous + current) % BABYBEAR_PRIME;
    previous = current;
    current = next;
  }
  return Number(current);
}

const SHA512_MESSAGE = new TextEncoder().encode('abc');
// SHA-512("abc")
const SHA512_EXPECTED_HEX =
  'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
  '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f';

// HMAC-SHA512(key="key", message="the quick brown fox jumps over\0\0").
// Regenerate via:
//   cargo test -p binius-adapter print_dev_screen_mac -- --ignored --nocapture
// and paste the hex below.
const HMAC_KEY = new TextEncoder().encode('key');
const HMAC_MESSAGE = (() => {
  const buffer = new Uint8Array(32);
  buffer.set(new TextEncoder().encode('the quick brown fox jumps over'));
  return buffer;
})();
const HMAC_EXPECTED_HEX =
  'c7f8e53a0620f08e0d68673390e18e13ccd4d1fa9d5da1678f0d4721517432f31fca1a418323d5fd62bec0f03fade5fe03eea811d8f68264bd761ab3a69c81b9';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const PBKDF2_PASSWORD = new TextEncoder().encode('password');
const PBKDF2_SMOKE_ITERATIONS = 16;
const PBKDF2_BIP39_ITERATIONS = 2048;

// BIP-32 coin type indices (hardened, bit 31 set).
const COIN_TYPE_BITCOIN = 0x80000000;   // m/44'/0'/0'
const COIN_TYPE_ETHEREUM = 0x8000003c;  // m/44'/60'/0'

export default function MoproDevScreen() {
  const { ready, error: initError } = useMopro();
  const [fibonacciResult, setFibonacciResult] = useState<RunResult>({ kind: 'idle' });
  const [check42Result, setCheck42Result] = useState<RunResult>({ kind: 'idle' });
  const [sha512Result, setSha512Result] = useState<RunResult>({ kind: 'idle' });
  const [hmacResult, setHmacResult] = useState<RunResult>({ kind: 'idle' });
  const [pbkdf2SmokeResult, setPbkdf2SmokeResult] = useState<RunResult>({ kind: 'idle' });
  const [pbkdf2Bip39Result, setPbkdf2Bip39Result] = useState<RunResult>({ kind: 'idle' });
  const [bip32BitcoinResult, setBip32BitcoinResult] = useState<RunResult>({ kind: 'idle' });
  const [bip32EthereumResult, setBip32EthereumResult] = useState<RunResult>({ kind: 'idle' });
  const [ethAddressResult, setEthAddressResult] = useState<RunResult>({ kind: 'idle' });
  const [mnemonicToAddressResult, setMnemonicToAddressResult] = useState<RunResult>({ kind: 'idle' });

  const runFibonacci = async () => {
    setFibonacciResult({ kind: 'running' });
    try {
      const proveResult = await plonky3ProveFibonacci(FIB_STEPS);
      const expected = expectedFibonacciFinal(FIB_STEPS);
      const verified = await plonky3VerifyFibonacci(proveResult.proof, expected);
      setFibonacciResult({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setFibonacciResult({
        kind: 'error',
        message: error instanceof Error ? error.message : String(error),
      });
    }
  };

  const runCheck42 = async () => {
    setCheck42Result({ kind: 'running' });
    try {
      const proveResult = await biniusProveCheck42(42n);
      const verified = await biniusVerifyCheck42(proveResult.proof, 42n);
      setCheck42Result({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setCheck42Result({
        kind: 'error',
        message: error instanceof Error ? error.message : String(error),
      });
    }
  };

  const runSha512 = async () => {
    setSha512Result({ kind: 'running' });
    try {
      const proveResult = await biniusProveSha512(SHA512_MESSAGE);
      const verified = await biniusVerifySha512(
        proveResult.proof,
        BigInt(SHA512_MESSAGE.length),
        hexToBytes(SHA512_EXPECTED_HEX),
      );
      setSha512Result({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setSha512Result({
        kind: 'error',
        message: error instanceof Error ? error.message : String(error),
      });
    }
  };

  const runPbkdf2 = async (iterations: number, setResult: (r: RunResult) => void) => {
    setResult({ kind: 'running' });
    try {
      // Compute expected seed on the native side — no PBKDF2 implementation needed in JS.
      const expectedSeed = await biniusPbkdf2ReferenceSeed(PBKDF2_PASSWORD, iterations);
      const proveResult = await biniusProvePbkdf2(PBKDF2_PASSWORD, iterations);
      const verified = await biniusVerifyPbkdf2(proveResult.proof, iterations, expectedSeed);
      setResult({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setResult({ kind: 'error', message: error instanceof Error ? error.message : String(error) });
    }
  };

  const runEthAddress = async () => {
    setEthAddressResult({ kind: 'running' });
    try {
      // Derive BIP-32 Ethereum child key from the test password.
      const seed = await biniusPbkdf2ReferenceSeed(PBKDF2_PASSWORD, PBKDF2_BIP39_ITERATIONS);
      const privkey = await biniusBip32ReferenceChildKey(seed, COIN_TYPE_ETHEREUM);
      const expectedAddress = await biniusEthAddressReference(privkey);
      const proveResult = await biniusProveEthAddress(privkey);
      const verified = await biniusVerifyEthAddress(proveResult.proof, expectedAddress);
      setEthAddressResult({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setEthAddressResult({ kind: 'error', message: error instanceof Error ? error.message : String(error) });
    }
  };

  const runBip32 = async (coinType: number, setResult: (r: RunResult) => void) => {
    setResult({ kind: 'running' });
    try {
      const seed = await biniusPbkdf2ReferenceSeed(PBKDF2_PASSWORD, PBKDF2_BIP39_ITERATIONS);
      const expectedKey = await biniusBip32ReferenceChildKey(seed, coinType);
      const proveResult = await biniusProveBip32(seed, coinType);
      const verified = await biniusVerifyBip32(proveResult.proof, coinType, expectedKey);
      setResult({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setResult({ kind: 'error', message: error instanceof Error ? error.message : String(error) });
    }
  };

  const runMnemonicToAddress = async () => {
    setMnemonicToAddressResult({ kind: 'running' });
    try {
      const expectedAddress = await biniusMnemonicToAddressReference(PBKDF2_PASSWORD);
      const proveResult = await biniusProveMnemonicToAddress(PBKDF2_PASSWORD);
      const verified = await biniusVerifyMnemonicToAddress(proveResult.proof, expectedAddress);
      setMnemonicToAddressResult({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setMnemonicToAddressResult({
        kind: 'error',
        message: error instanceof Error ? error.message : String(error),
      });
    }
  };

  const runHmac = async () => {
    setHmacResult({ kind: 'running' });
    try {
      const proveResult = await biniusProveHmacSha512(HMAC_KEY, HMAC_MESSAGE);
      const verified = await biniusVerifyHmacSha512(
        proveResult.proof,
        hexToBytes(HMAC_EXPECTED_HEX),
      );
      setHmacResult({
        kind: 'ok',
        proveMs: Number(proveResult.elapsedMs),
        verified,
        proofBytes: proveResult.proof.byteLength,
      });
    } catch (error: unknown) {
      setHmacResult({
        kind: 'error',
        message: error instanceof Error ? error.message : String(error),
      });
    }
  };

  return (
    <ScrollView contentContainerStyle={{ padding: 20, gap: 24 }}>
      <Text style={{ fontSize: 22, fontWeight: '700' }}>Mopro smoke test</Text>

      <View>
        <Text>
          Init: {ready ? 'ready' : initError ? `error: ${initError.message}` : 'loading…'}
        </Text>
      </View>

      <Section
        title={`Plonky3 — Fibonacci (${FIB_STEPS} steps)`}
        result={fibonacciResult}
        disabled={!ready}
        onRun={runFibonacci}
      />

      <Section
        title="Binius — input == 42"
        result={check42Result}
        disabled={!ready}
        onRun={runCheck42}
      />

      <Section
        title="Binius — SHA-512('abc')"
        result={sha512Result}
        disabled={!ready}
        onRun={runSha512}
      />

      <Section
        title="Binius — HMAC-SHA512('key', 32B msg)"
        result={hmacResult}
        disabled={!ready}
        onRun={runHmac}
      />

      <Section
        title={`Binius — PBKDF2 smoke (c=${PBKDF2_SMOKE_ITERATIONS})`}
        result={pbkdf2SmokeResult}
        disabled={!ready}
        onRun={() => runPbkdf2(PBKDF2_SMOKE_ITERATIONS, setPbkdf2SmokeResult)}
      />

      <Section
        title={`Binius — PBKDF2 BIP-39 (c=${PBKDF2_BIP39_ITERATIONS}) ⚠ slow`}
        result={pbkdf2Bip39Result}
        disabled={!ready}
        onRun={() => runPbkdf2(PBKDF2_BIP39_ITERATIONS, setPbkdf2Bip39Result)}
      />

      <Section
        title="Binius — BIP-32 Bitcoin m/44'/0'/0'"
        result={bip32BitcoinResult}
        disabled={!ready}
        onRun={() => runBip32(COIN_TYPE_BITCOIN, setBip32BitcoinResult)}
      />

      <Section
        title="Binius — BIP-32 Ethereum m/44'/60'/0'"
        result={bip32EthereumResult}
        disabled={!ready}
        onRun={() => runBip32(COIN_TYPE_ETHEREUM, setBip32EthereumResult)}
      />

      <Section
        title="Binius — secp256k1 + Keccak → ETH address ⚠ slow"
        result={ethAddressResult}
        disabled={!ready}
        onRun={runEthAddress}
      />

      <Section
        title="Binius — full BIP-39 → ETH address (L7) ⚠⚠ slowest"
        result={mnemonicToAddressResult}
        disabled={!ready}
        onRun={runMnemonicToAddress}
      />
    </ScrollView>
  );
}

function Section({
  title,
  result,
  disabled,
  onRun,
}: {
  title: string;
  result: RunResult;
  disabled: boolean;
  onRun: () => void;
}) {
  return (
    <View style={{ gap: 8 }}>
      <Text style={{ fontSize: 16, fontWeight: '600' }}>{title}</Text>
      <Pressable
        onPress={onRun}
        disabled={disabled || result.kind === 'running'}
        style={{
          paddingVertical: 12,
          paddingHorizontal: 16,
          backgroundColor: disabled ? '#888' : '#FACC15',
          borderRadius: 8,
          alignItems: 'center',
        }}
      >
        <Text style={{ color: '#0D0D0D', fontWeight: '700' }}>
          {result.kind === 'running' ? 'Running…' : 'Prove + verify'}
        </Text>
      </Pressable>
      {result.kind === 'ok' && (
        <Text style={{ fontFamily: 'Courier', fontSize: 13 }}>
          {`prove: ${result.proveMs} ms\nverified: ${result.verified}\nproof: ${result.proofBytes} bytes`}
        </Text>
      )}
      {result.kind === 'error' && (
        <Text style={{ color: '#ff4444', fontFamily: 'Courier', fontSize: 13 }}>
          {result.message}
        </Text>
      )}
    </View>
  );
}
