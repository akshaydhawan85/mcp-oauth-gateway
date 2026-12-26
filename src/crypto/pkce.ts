import { createHash } from 'node:crypto';
import { randomToken, safeEqual } from './random.js';

// RFC 7636 section 4.1: 43-128 characters from the unreserved set.
const VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
// base64url(SHA-256(verifier)) is always 43 characters without padding.
const S256_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

export function isValidCodeVerifier(verifier: string): boolean {
  return VERIFIER_RE.test(verifier);
}

export function isValidS256Challenge(challenge: string): boolean {
  return S256_CHALLENGE_RE.test(challenge);
}

export function s256(verifier: string): string {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

export function verifyPkceS256(verifier: string, challenge: string): boolean {
  if (!isValidCodeVerifier(verifier) || !isValidS256Challenge(challenge)) return false;
  return safeEqual(s256(verifier), challenge);
}

export function createPkcePair(): { verifier: string; challenge: string } {
  const verifier = randomToken(32); // 43 chars
  return { verifier, challenge: s256(verifier) };
}
