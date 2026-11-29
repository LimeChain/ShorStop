import bs58 from 'bs58';

export function assertVerifiedSolanaSource(
  provenAddress: Uint8Array,
  selectedAddress: string,
): void {
  if (provenAddress.length !== 32) {
    throw new Error('Verifier returned an invalid Solana source address length.');
  }

  let selectedBytes: Uint8Array;
  try {
    selectedBytes = bs58.decode(selectedAddress);
  } catch {
    throw new Error('Selected source account has an invalid Solana address.');
  }
  if (selectedBytes.length !== 32 || bs58.encode(selectedBytes) !== selectedAddress) {
    throw new Error('Selected source account has an invalid Solana address.');
  }
  if (bs58.encode(provenAddress) !== selectedAddress) {
    throw new Error('Verified Solana source address does not match the selected legacy account.');
  }
}
