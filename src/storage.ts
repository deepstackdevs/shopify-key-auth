import type { StoredTokenRecord, TokenStorage } from './types.js';
import { normalizeShop } from './utils.js';

/**
 * Built-in in-memory `TokenStorage` implementation keyed by normalized shop hostname.
 */
export class MemoryTokenStorage implements TokenStorage {
  private readonly store = new Map<string, StoredTokenRecord>();

  public get(shop: string): StoredTokenRecord | null {
    const key = normalizeShop(shop);
    const entry = this.store.get(key);
    return entry ? { ...entry } : null;
  }

  public set(shop: string, token: StoredTokenRecord): void {
    const key = normalizeShop(shop);
    this.store.set(key, { ...token });
  }

  public delete(shop: string): void {
    const key = normalizeShop(shop);
    this.store.delete(key);
  }

  public clear(): void {
    this.store.clear();
  }

  public get size(): number {
    return this.store.size;
  }

  public shops(): string[] {
    return Array.from(this.store.keys());
  }
}
