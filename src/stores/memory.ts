import type { GatewayStores, TtlStore } from './types.js';

interface Entry<T> {
  value: T;
  expiresAt: number | undefined;
}

/**
 * Single-process store. Values are deep-cloned on the way in and out so code
 * cannot accidentally depend on shared mutable references, which would hide
 * bugs that a networked store would expose.
 */
export class MemoryTtlStore<T> implements TtlStore<T> {
  private readonly map = new Map<string, Entry<T>>();
  private readonly timer: NodeJS.Timeout;

  constructor(
    private readonly now: () => number = Date.now,
    sweepIntervalMs = 60_000,
  ) {
    this.timer = setInterval(() => this.sweep(), sweepIntervalMs);
    this.timer.unref();
  }

  async get(key: string): Promise<T | undefined> {
    const e = this.live(key);
    return e ? structuredClone(e.value) : undefined;
  }

  async set(key: string, value: T, ttlSeconds?: number): Promise<void> {
    this.map.set(key, { value: structuredClone(value), expiresAt: this.expiry(ttlSeconds) });
  }

  async setIfAbsent(key: string, value: T, ttlSeconds?: number): Promise<boolean> {
    if (this.live(key)) return false;
    await this.set(key, value, ttlSeconds);
    return true;
  }

  async take(key: string): Promise<T | undefined> {
    const e = this.live(key);
    this.map.delete(key);
    return e ? e.value : undefined;
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }

  get size(): number {
    return this.map.size;
  }

  close(): void {
    clearInterval(this.timer);
  }

  private live(key: string): Entry<T> | undefined {
    const e = this.map.get(key);
    if (!e) return undefined;
    if (e.expiresAt !== undefined && e.expiresAt <= this.now()) {
      this.map.delete(key);
      return undefined;
    }
    return e;
  }

  private expiry(ttlSeconds?: number): number | undefined {
    return ttlSeconds === undefined ? undefined : this.now() + Math.max(0, ttlSeconds) * 1000;
  }

  private sweep(): void {
    const t = this.now();
    for (const [k, e] of this.map) if (e.expiresAt !== undefined && e.expiresAt <= t) this.map.delete(k);
  }
}

export function createMemoryStores(now: () => number = Date.now): GatewayStores {
  return {
    clients: new MemoryTtlStore(now),
    authRequests: new MemoryTtlStore(now),
    upstreamTransactions: new MemoryTtlStore(now),
    codes: new MemoryTtlStore(now),
    usedCodes: new MemoryTtlStore(now),
    grants: new MemoryTtlStore(now),
    refreshTokens: new MemoryTtlStore(now),
    usedRefreshTokens: new MemoryTtlStore(now),
  };
}
