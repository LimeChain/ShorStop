const SYMBOL_DISPOSE: symbol = (Symbol as any).dispose ?? Symbol.for('@@dispose');

const utf8Encoder = new TextEncoder();

/**
A string-shaped wrapper around a Uint8Array.
Use it for any secret to avoid putting sensitive material into JS String values, which are immutable
and live until garbage collection (no way to overwrite them).

1. Allocate via `fromUtf8` or `fromBytes`
2. Do its work via `borrowBytes`
3. Call `clear()`

Or use `using` for explicit resource management.
*/
export class SecureString {
  private buffer: Uint8Array | null;

  private constructor(buffer: Uint8Array) {
    this.buffer = buffer;
  }

  static fromUtf8(value: string): SecureString {
    return new SecureString(utf8Encoder.encode(value));
  }

  // `transferOwnership = true` means the caller hands us the buffer and
  // promises not to touch it again; we will zero it on clear. Otherwise we
  // copy.
  static fromBytes(bytes: Uint8Array, transferOwnership = false): SecureString {
    return new SecureString(transferOwnership ? bytes : new Uint8Array(bytes));
  }

  static empty(): SecureString {
    return new SecureString(new Uint8Array(0));
  }

  get length(): number {
    return this.buffer ? this.buffer.length : 0;
  }

  get isCleared(): boolean {
    return this.buffer === null;
  }

  byteAt(index: number): number {
    const buffer = this.requireLive();
    if (index < 0 || index >= buffer.length) {
      throw new RangeError(`SecureString index ${index} out of bounds`);
    }
    return buffer[index]!;
  }

  // Synchronous borrow. The callback must NOT retain a reference to the
  // buffer past its return; if it needs to outlive the callback, copy the
  // bytes into a freshly allocated buffer the caller controls.
  borrowBytes<T>(fn: (bytes: Uint8Array) => T): T {
    return fn(this.requireLive());
  }

  // Constant-time byte equality. Returns false if either side is cleared.
  equals(other: SecureString): boolean {
    if (!this.buffer || !other.buffer) return false;
    if (this.buffer.length !== other.buffer.length) return false;
    let diff = 0;
    for (let i = 0; i < this.buffer.length; i++) {
      diff |= this.buffer[i]! ^ other.buffer[i]!;
    }
    return diff === 0;
  }

  append(other: SecureString): void {
    const left = this.requireLive();
    const right = other.requireLive();
    const merged = new Uint8Array(left.length + right.length);
    merged.set(left, 0);
    merged.set(right, left.length);
    left.fill(0);
    this.buffer = merged;
  }

  clone(): SecureString {
    return new SecureString(new Uint8Array(this.requireLive()));
  }

  clear(): void {
    if (this.buffer) {
      this.buffer.fill(0);
      this.buffer = null;
    }
  }

  // Block accidental string coercion. If a SecureString sneaks into a
  // template literal or `+` expression the surrounding code will throw
  // instead of silently leaking.
  toString(): string {
    throw new Error('SecureString cannot be coerced to a string');
  }

  toJSON(): never {
    throw new Error('SecureString cannot be serialised to JSON');
  }

  [Symbol.toPrimitive](): never {
    throw new Error('SecureString cannot be coerced to a primitive');
  }

  [SYMBOL_DISPOSE](): void {
    this.clear();
  }

  private requireLive(): Uint8Array {
    if (!this.buffer) {
      throw new Error('SecureString has been cleared');
    }
    return this.buffer;
  }
}
