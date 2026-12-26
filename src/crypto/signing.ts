import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, type JWK } from 'jose';

export const SIGNING_ALG = 'ES256';

export interface SigningKey {
  kid: string;
  alg: typeof SIGNING_ALG;
  privateKey: KeyObject | CryptoKey;
  publicKey: KeyObject | CryptoKey;
  publicJwk: JWK;
}

/** Ephemeral key for development; tokens become invalid on restart. */
export async function generateSigningKey(): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair(SIGNING_ALG, { extractable: true });
  return fromPair(privateKey, publicKey);
}

/** Imports a PKCS#8 PEM P-256 private key (production). */
export async function importSigningKey(pem: string): Promise<SigningKey> {
  const privateKey = createPrivateKey({ key: pem, format: 'pem' });
  if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new Error('Signing key must be an EC P-256 private key (ES256)');
  }
  return fromPair(privateKey, createPublicKey(privateKey));
}

async function fromPair(privateKey: KeyObject | CryptoKey, publicKey: KeyObject | CryptoKey): Promise<SigningKey> {
  const jwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(jwk);
  return {
    kid,
    alg: SIGNING_ALG,
    privateKey,
    publicKey,
    publicJwk: { ...jwk, kid, alg: SIGNING_ALG, use: 'sig' },
  };
}
