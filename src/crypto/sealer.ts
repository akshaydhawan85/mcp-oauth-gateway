import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

/**
 * Envelope format: v1.<kid>.<iv>.<ciphertext>.<tag>, all parts base64url.
 *
 * AES-256-GCM with a 96-bit random IV. The additional authenticated data binds
 * the format version, the key id and a caller-supplied context (the gateway
 * grant id), so a sealed blob copied onto another grant fails to open.
 */
const VERSION = 'v1';
const KID_RE = /^[A-Za-z0-9_-]{1,32}$/;

export interface SealingKey {
  kid: string;
  key: Buffer;
}

export class SealedDataError extends Error {
  constructor(message = 'Sealed data could not be opened') {
    super(message);
    this.name = 'SealedDataError';
  }
}

export class TokenSealer {
  private readonly active: SealingKey;
  private readonly byKid: Map<string, Buffer>;

  /** The first key seals; every key can open (supports rotation). */
  constructor(keys: readonly SealingKey[]) {
    const [first] = keys;
    if (!first) throw new Error('At least one sealing key is required');
    this.byKid = new Map();
    for (const k of keys) {
      if (!KID_RE.test(k.kid)) throw new Error(`Invalid sealing key id: ${k.kid}`);
      if (k.key.length !== 32) throw new Error(`Sealing key ${k.kid} must be 32 bytes`);
      if (this.byKid.has(k.kid)) throw new Error(`Duplicate sealing key id: ${k.kid}`);
      this.byKid.set(k.kid, k.key);
    }
    this.active = first;
  }

  get activeKid(): string {
    return this.active.kid;
  }

  seal(plaintext: string, context: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.active.key, iv);
    cipher.setAAD(aad(this.active.kid, context));
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return [VERSION, this.active.kid, iv.toString('base64url'), ct.toString('base64url'), tag.toString('base64url')].join('.');
  }

  open(sealed: string, context: string): string {
    const parts = sealed.split('.');
    if (parts.length !== 5 || parts[0] !== VERSION) throw new SealedDataError('Unsupported sealed data format');
    const [, kid, ivB64, ctB64, tagB64] = parts as [string, string, string, string, string];
    const key = this.byKid.get(kid);
    if (!key) throw new SealedDataError('Unknown sealing key');
    const iv = Buffer.from(ivB64, 'base64url');
    const tag = Buffer.from(tagB64, 'base64url');
    if (iv.length !== 12 || tag.length !== 16) throw new SealedDataError();
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(aad(kid, context));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64url')), decipher.final()]).toString('utf8');
    } catch {
      throw new SealedDataError();
    }
  }

  /** Parses "kid:base64url-key[,kid2:key2...]"; the first entry is the active key. */
  static parseKeys(spec: string): SealingKey[] {
    return spec
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((entry) => {
        const idx = entry.indexOf(':');
        if (idx <= 0) throw new Error('Sealing keys must look like "kid:base64urlKey"');
        return { kid: entry.slice(0, idx), key: Buffer.from(entry.slice(idx + 1), 'base64url') };
      });
  }

  static generateKey(kid = `dev-${randomBytes(3).toString('hex')}`): SealingKey {
    return { kid, key: randomBytes(32) };
  }
}

function aad(kid: string, context: string): Buffer {
  return Buffer.from(`${VERSION}|${kid}|${context}`, 'utf8');
}
