import { pbkdf2Sync, ECDH } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { HDKey } from '@scure/bip32';
import { keccak_256 } from '@noble/hashes/sha3.js';

const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const hex = bytes => Buffer.from(bytes).toString('hex');
function derive(phrase, iterations, path) {
  const seed = pbkdf2Sync(phrase.normalize('NFKD'), 'mnemonic', iterations, 64, 'sha512');
  const key = HDKey.fromMasterSeed(seed).derive(path);
  const publicKey = ECDH.convertKey(key.publicKey, 'secp256k1', undefined, undefined, 'uncompressed');
  return {
    address: hex(keccak_256(publicKey.subarray(1)).subarray(12)),
    child_private_key: hex(key.privateKey),
    child_public_key: hex(key.publicKey),
  };
}
const pathFor = (account, change, index) => "m/44'/60'/" + account + "'/" + change + '/' + index;
const addresses = {};
for (const count of [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048]) {
  addresses[count] = derive(mnemonic, count, pathFor(0, 0, 0)).address;
}
assert.equal(addresses[2048], '9858effd232b4033e47d90003d41ec34ecaeda94');
const pathCases = [[1, 0, 0], [2, 1, 7], [5, 0, 2]].map(([account, change, address_index]) => ({
  mnemonic, account, change, address_index,
  derivation_path: pathFor(account, change, address_index),
  results: Object.fromEntries([1, 2, 2048].map(c => [c, derive(mnemonic, c, pathFor(account, change, address_index))])),
}));
const lock = JSON.parse(readFileSync(new URL('./package-lock.json', import.meta.url), 'utf8'));
const result = {
  mnemonic, derivation_path: pathFor(0, 0, 0), account: 0, change: 0, address_index: 0, addresses,
  path_cases: pathCases,
  legacy_hardened_account: { path: "m/44'/60'/0'", iterations: 2048, ...derive(mnemonic, 2048, "m/44'/60'/0'") },
  provenance: {
    fixture_kind: 'Public synthetic test mnemonic; not user key material.',
    implementation: 'Node crypto PBKDF2; @scure/bip32 HD derivation; OpenSSL secp256k1 point decoding; @noble/hashes Keccak-256.',
    node: process.version, openssl: process.versions.openssl,
    packages: Object.fromEntries(Object.entries(lock.packages).filter(([name]) => name.startsWith('node_modules/')).map(([name, value]) => [name, { version: value.version, integrity: value.integrity }])),
  },
};
writeFileSync(new URL('./fixtures.json', import.meta.url), JSON.stringify(result, null, 2) + '\n');
console.log(JSON.stringify({ default_address: addresses[2048], nonzero_paths: pathCases.map(p => ({ path: p.derivation_path, address: p.results[2048].address })) }, null, 2));
