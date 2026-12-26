import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { errors as joseErrors, jwtVerify, SignJWT } from 'jose';
import { randomToken } from '../crypto/random.js';
import type { SigningKey } from '../crypto/signing.js';

/**
 * Gateway access tokens: RFC 9068 JWT profile (typ "at+jwt"), ES256.
 * They are only ever accepted by this gateway's MCP endpoint (aud = resource)
 * and never forwarded to backends.
 */
export interface AccessTokenClaims {
  sub: string;
  client_id: string;
  scope: string;
  /** Gateway grant id; lets the resource server check revocation. */
  gid: string;
  exp: number;
  iat: number;
  jti: string;
}

export class AccessTokenService {
  constructor(
    private readonly opts: { issuer: string; audience: string; ttlSeconds: number; key: SigningKey },
  ) {}

  async issue(p: { subject: string; clientId: string; scopes: string[]; grantId: string }): Promise<{ token: string; expiresIn: number }> {
    const now = Math.floor(Date.now() / 1000);
    const token = await new SignJWT({ client_id: p.clientId, scope: p.scopes.join(' '), gid: p.grantId })
      .setProtectedHeader({ alg: this.opts.key.alg, kid: this.opts.key.kid, typ: 'at+jwt' })
      .setIssuer(this.opts.issuer)
      .setAudience(this.opts.audience)
      .setSubject(p.subject)
      .setIssuedAt(now)
      .setExpirationTime(now + this.opts.ttlSeconds)
      .setJti(randomToken(16))
      .sign(this.opts.key.privateKey);
    return { token, expiresIn: this.opts.ttlSeconds };
  }

  async verify(token: string): Promise<AccessTokenClaims> {
    try {
      const { payload } = await jwtVerify(token, this.opts.key.publicKey, {
        issuer: this.opts.issuer,
        audience: this.opts.audience,
        algorithms: [this.opts.key.alg],
        typ: 'at+jwt',
        requiredClaims: ['sub', 'exp', 'iat', 'jti', 'client_id', 'gid'],
      });
      if (typeof payload.client_id !== 'string' || typeof payload.gid !== 'string' || typeof payload.scope !== 'string') {
        throw new InvalidTokenError('Malformed access token');
      }
      return payload as unknown as AccessTokenClaims;
    } catch (err) {
      if (err instanceof InvalidTokenError) throw err;
      if (err instanceof joseErrors.JWTExpired) throw new InvalidTokenError('Token has expired');
      if (err instanceof joseErrors.JWTClaimValidationFailed && err.claim === 'aud') {
        throw new InvalidTokenError('Token was not issued for this resource');
      }
      throw new InvalidTokenError('Invalid access token');
    }
  }
}
