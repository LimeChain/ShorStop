import assert from 'node:assert/strict';
import test from 'node:test';
import bs58 from 'bs58';

import { assertVerifiedSolanaSource } from './proof-solana-source.ts';

const source = Uint8Array.from({ length: 32 }, (_, index) => index);
const sourceAddress = bs58.encode(source);

test('accepts verified bytes matching the selected base58 Solana address', () => {
  assert.doesNotThrow(() => assertVerifiedSolanaSource(source, sourceAddress));
  assert.doesNotThrow(() =>
    assertVerifiedSolanaSource(new Uint8Array(32), '1'.repeat(32)),
  );
});

test('rejects a valid proof source belonging to another selected wallet', () => {
  const otherSource = source.slice();
  otherSource[31] ^= 1;
  assert.throws(
    () => assertVerifiedSolanaSource(source, bs58.encode(otherSource)),
    /does not match the selected legacy account/,
  );
});

test('rejects verifier source addresses with an invalid byte length', () => {
  for (const length of [0, 31, 33]) {
    assert.throws(
      () => assertVerifiedSolanaSource(new Uint8Array(length), sourceAddress),
      /invalid Solana source address length/,
    );
  }
});

test('rejects malformed, wrong-length, or padded selected addresses', () => {
  const invalidAddresses = [
    '',
    '0OIl',
    '1'.repeat(31),
    '1'.repeat(33),
    ` ${sourceAddress}`,
    `${sourceAddress}\n`,
  ];
  for (const address of invalidAddresses) {
    assert.throws(
      () => assertVerifiedSolanaSource(source, address),
      /invalid Solana address/,
    );
  }
});
