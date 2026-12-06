import { generateKeyPairJwk, type KeyPairJwk } from "@shared/poppy-crypto";
import type { ConversationRecord } from "@shared/types";

export interface PoppySessionRecord {
  key: string; // `${client_id}::${sid}::${sub}`
  client_id: string;
  sid: string;
  sub: string;
  account_id?: string;
  ended: boolean;
  created_at: string;
}

export interface AuthCodeRecord {
  code: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: string;
  scope: string;
  nonce?: string;
  account_id: string;
  resource?: string;
  expires_at: number;
  used: boolean;
}

export interface DeviceCodeRecord {
  device_code: string;
  user_code: string;
  client_id: string;
  scope: string;
  resource?: string;
  account_id?: string;
  approved: boolean;
  denied: boolean;
  expires_at: number;
}

export interface RefreshTokenRecord {
  token: string;
  client_id: string;
  account_id: string;
  scope: string;
  dpop_jkt?: string;
  revoked: boolean;
  expires_at: number;
}

export interface BrowserJoinCodeRecord {
  code: string;
  join_secret: string;
  expires_at: number;
  authorized: boolean;
  used: boolean;
  client_id?: string;
  sid?: string;
  sub?: string;
  account_id?: string;
  scopes?: string[];
}

export interface OAuthPkceStateRecord {
  issuer: string;
  resource?: string;
  token_endpoint: string;
  redirect_uri: string;
  code_verifier: string;
  oidc_nonce?: string;
}

export interface OAuthEndpointBinding {
  issuer: string;
  resource?: string;
  token_endpoint: string;
}

export interface DemoOrder {
  id: string;
  account_id: string;
  item: string;
  amount_usd: number;
  status: "processing" | "shipped" | "delivered" | "cancelled";
  created_at: string;
}

export const DEMO_ORDER_TTL_SECONDS = 7 * 24 * 60 * 60;

export interface KeyRing {
  companyEs256: KeyPairJwk;
  agentEs256: KeyPairJwk;
  agentPs384: KeyPairJwk;
}

export interface StoreBackend {
  get<T>(key: string): Promise<T | null>;
  take<T>(key: string): Promise<T | null>;
  put<T>(key: string, value: T, ttlSeconds?: number): Promise<void>;
  del(key: string): Promise<void>;
  consumeRateLimit(key: string, limit: number, windowSeconds: number): Promise<RateLimitResult>;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export class MemoryStoreBackend implements StoreBackend {
  private map = new Map<string, { value: unknown; expiresAt?: number }>();
  private rateLimits = new Map<string, { windowStart: number; count: number; expiresAt: number }>();

  async get<T>(key: string): Promise<T | null> {
    const entry = this.map.get(key);
    if (!entry) return null;
    if (entry.expiresAt && Date.now() > entry.expiresAt) {
      this.map.delete(key);
      return null;
    }
    return structuredClone(entry.value) as T;
  }

  async take<T>(key: string): Promise<T | null> {
    const entry = this.map.get(key);
    if (!entry) return null;
    this.map.delete(key);
    if (entry.expiresAt && Date.now() > entry.expiresAt) return null;
    return structuredClone(entry.value) as T;
  }

  async put<T>(key: string, value: T, ttlSeconds?: number): Promise<void> {
    this.map.set(key, {
      value: structuredClone(value),
      expiresAt: ttlSeconds ? Date.now() + ttlSeconds * 1000 : undefined,
    });
  }

  async del(key: string): Promise<void> {
    this.map.delete(key);
  }

  async consumeRateLimit(
    key: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = Math.max(1, windowSeconds) * 1000;
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const previous = this.rateLimits.get(key);
    const count = previous?.windowStart === windowStart ? previous.count + 1 : 1;
    this.rateLimits.set(key, {
      windowStart,
      count,
      expiresAt: windowStart + windowMs * 2,
    });
    if (this.rateLimits.size > 10_000) {
      for (const [entryKey, value] of this.rateLimits) {
        if (value.expiresAt <= now) this.rateLimits.delete(entryKey);
      }
    }
    return {
      allowed: count <= limit,
      remaining: Math.max(0, limit - count),
      retryAfterSeconds: Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000)),
    };
  }
}

export class DurableObjectStoreBackend implements StoreBackend {
  constructor(private stub: DurableObjectStub) {}

  async get<T>(key: string): Promise<T | null> {
    const res = await this.stub.fetch("https://store.internal/kv", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "get", key }),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { found: boolean; value: T | null };
    return data.found ? data.value : null;
  }

  async take<T>(key: string): Promise<T | null> {
    const res = await this.stub.fetch("https://store.internal/kv", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "take", key }),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { found: boolean; value: T | null };
    return data.found ? data.value : null;
  }

  async put<T>(key: string, value: T, ttlSeconds?: number): Promise<void> {
    await this.stub.fetch("https://store.internal/kv", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "put", key, value, ttlSeconds }),
    });
  }

  async del(key: string): Promise<void> {
    await this.stub.fetch("https://store.internal/kv", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "del", key }),
    });
  }

  async consumeRateLimit(
    key: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const res = await this.stub.fetch("https://store.internal/kv", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "rate_limit", key, limit, windowSeconds }),
    });
    if (!res.ok) throw new Error("Rate limit storage is unavailable.");
    return (await res.json()) as RateLimitResult;
  }
}

export async function getOrCreateKeyRing(store: StoreBackend): Promise<KeyRing> {
  const existing = await store.get<KeyRing>("system:keyring:v1");
  if (existing) return existing;

  const [companyEs256, agentEs256, agentPs384] = await Promise.all([
    generateKeyPairJwk("ES256"),
    generateKeyPairJwk("ES256"),
    generateKeyPairJwk("PS384"),
  ]);
  const ring: KeyRing = { companyEs256, agentEs256, agentPs384 };
  await store.put("system:keyring:v1", ring);
  return ring;
}

export function sessionKey(clientId: string, sid: string, sub: string): string {
  return `session:${clientId}::${sid}::${sub}`;
}

export async function getOrSeedOrders(
  store: StoreBackend,
  accountId: string,
): Promise<DemoOrder[]> {
  const key = `orders:${accountId}`;
  const existing = await store.get<DemoOrder[]>(key);
  if (existing) return existing;

  const seeded: DemoOrder[] = [
    {
      id: "ord_1042",
      account_id: accountId,
      item: "Summit Trail Jacket (Slate, M)",
      amount_usd: 189,
      status: "shipped",
      created_at: "2026-11-28T14:22:00Z",
    },
    {
      id: "ord_1038",
      account_id: accountId,
      item: "Merino Base Layer Crew (Charcoal)",
      amount_usd: 94,
      status: "delivered",
      created_at: "2026-11-12T09:15:00Z",
    },
  ];
  await store.put(key, seeded, DEMO_ORDER_TTL_SECONDS);
  return seeded;
}

export async function getConversation(
  store: StoreBackend,
  id: string,
): Promise<ConversationRecord | null> {
  return store.get<ConversationRecord>(`conv:${id}`);
}

export async function saveConversation(
  store: StoreBackend,
  conv: ConversationRecord,
): Promise<void> {
  const bounded = {
    ...conv,
    events: conv.events.slice(-100),
    handledRequestIds: conv.handledRequestIds.slice(-100),
  };
  await store.put(`conv:${conv.conversation_id}`, bounded, 86_400);
}
