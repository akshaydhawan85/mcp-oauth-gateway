import { describe, expect, it } from 'vitest';
import { createPkcePair, isValidCodeVerifier, s256, verifyPkceS256 } from '../../src/crypto/pkce.js';
import { safeEqual } from '../../src/crypto/random.js';
import { SealedDataError, TokenSealer } from '../../src/crypto/sealer.js';

describe('TokenSealer (AES-256-GCM)', () => {
  const k1 = TokenSealer.generateKey('k1');
  const k2 = TokenSealer.generateKey('k2');

  it('round-trips and never contains the plaintext', () => {
    const s = new TokenSealer([k1]);
    const sealed = s.seal('upstream-refresh-token-value', 'grant-1');
    expect(sealed.startsWith('v1.k1.')).toBe(true);
    expect(sealed).not.toContain('upstream-refresh-token-value');
    expect(s.open(sealed, 'grant-1')).toBe('upstream-refresh-token-value');
  });

  it('detects a tampered ciphertext', () => {
    const s = new TokenSealer([k1]);
    const parts = s.seal('secret', 'g').split('.');
    const ct = Buffer.from(parts[3]!, 'base64url');
    ct[0] = ct[0]! ^ 0x01;
    parts[3] = ct.toString('base64url');
    expect(() => s.open(parts.join('.'), 'g')).toThrow(SealedDataError);
  });

  it('detects a tampered authentication tag', () => {
    const s = new TokenSealer([k1]);
    const parts = s.seal('secret', 'g').split('.');
    parts[4] = Buffer.alloc(16).toString('base64url');
    expect(() => s.open(parts.join('.'), 'g')).toThrow(SealedDataError);
  });

  it('refuses a blob moved to another grant (AAD binding)', () => {
    const s = new TokenSealer([k1]);
    const sealed = s.seal('secret', 'grant-A');
    expect(() => s.open(sealed, 'grant-B')).toThrow(SealedDataError);
  });

  it('supports rotation: new key seals, old key still opens', () => {
    const old = new TokenSealer([k1]).seal('legacy', 'g');
    const rotated = new TokenSealer([k2, k1]);
    expect(rotated.open(old, 'g')).toBe('legacy');
    expect(rotated.seal('fresh', 'g').split('.')[1]).toBe('k2');
  });

  it('rejects unknown key ids and malformed envelopes', () => {
    const sealed = new TokenSealer([k1]).seal('x', 'g');
    expect(() => new TokenSealer([k2]).open(sealed, 'g')).toThrow(/Unknown sealing key/);
    expect(() => new TokenSealer([k1]).open('v2.k1.a.b.c', 'g')).toThrow(SealedDataError);
  });

  it('validates keys and parses the env format', () => {
    expect(() => new TokenSealer([{ kid: 'short', key: Buffer.alloc(16) }])).toThrow(/32 bytes/);
    expect(() => new TokenSealer([])).toThrow();
    const spec = `a:${Buffer.alloc(32, 1).toString('base64url')},b:${Buffer.alloc(32, 2).toString('base64url')}`;
    const keys = TokenSealer.parseKeys(spec);
    expect(keys.map((k) => k.kid)).toEqual(['a', 'b']);
    expect(new TokenSealer(keys).activeKid).toBe('a');
  });
});

describe('PKCE S256', () => {
  it('verifies a matching verifier', () => {
    const { verifier, challenge } = createPkcePair();
    expect(verifyPkceS256(verifier, challenge)).toBe(true);
  });

  it('matches the RFC 7636 appendix B example', () => {
    expect(s256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('rejects a wrong verifier', () => {
    const { challenge } = createPkcePair();
    expect(verifyPkceS256(createPkcePair().verifier, challenge)).toBe(false);
  });

  it('rejects verifiers outside the RFC length and character rules', () => {
    expect(isValidCodeVerifier('short')).toBe(false);
    expect(isValidCodeVerifier('a'.repeat(129))).toBe(false);
    expect(isValidCodeVerifier(`${'a'.repeat(42)}!`)).toBe(false);
    expect(isValidCodeVerifier('a'.repeat(43))).toBe(true);
  });
});

describe('safeEqual', () => {
  it('compares in constant time without throwing on length mismatch', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abcd')).toBe(false);
    expect(safeEqual('', 'x')).toBe(false);
  });
});
