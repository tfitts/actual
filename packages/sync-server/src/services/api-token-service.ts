import crypto from 'crypto';

import { v4 as uuidv4 } from 'uuid';

import { getAccountDb } from '../account-db';
import { TOKEN_EXPIRATION_NEVER } from '../util/validate-user';

// ============================================
// Database Row Types (internal use)
// ============================================

/** Raw row from api_tokens table */
type ApiTokenRow = {
  id: string;
  user_id: string;
  name: string;
  token_hash: string;
  display_prefix: string;
  created_at: number;
  last_used_at: number | null;
  expires_at: number;
  enabled: number; // SQLite stores booleans as 0/1
};

/** Raw row from api_token_budgets table */
type ApiTokenBudgetRow = {
  token_id: string;
  file_id: string;
};

/** Database wrapper type */
type WrappedDatabase = {
  all<T = unknown>(sql: string, params?: unknown[]): T[];
  first<T = unknown>(sql: string, params?: unknown[]): T | null;
  mutate(
    sql: string,
    params?: unknown[],
  ): { changes: number; insertId: number | bigint };
  transaction<T>(fn: () => T): T;
};

// ============================================
// Public API Types (exported)
// ============================================

/** Result returned when creating a new token */
export type CreateTokenResult = {
  id: string;
  token: string; // Only exposed at creation time
  displayPrefix: string;
  name: string;
  budgetIds: string[];
  createdAt: number;
  expiresAt: number;
};

/** Result returned when validating a token successfully */
export type ValidateTokenResult = {
  userId: string;
  tokenId: string;
  budgetIds: string[];
};

/** Token information returned when listing tokens */
export type TokenListItem = {
  id: string;
  name: string;
  displayPrefix: string;
  createdAt: number;
  lastUsedAt: number | null;
  expiresAt: number;
  enabled: boolean;
  budgetIds: string[];
};

/** API Token Service interface */
export type ApiTokenService = {
  createToken(
    userId: string,
    name: string,
    budgetIds?: string[],
    expiresAt?: number | null,
  ): Promise<CreateTokenResult>;
  validateToken(token: string): Promise<ValidateTokenResult | null>;
  listTokens(userId: string): TokenListItem[];
  revokeToken(tokenId: string, userId: string): boolean;
  setTokenEnabled(tokenId: string, userId: string, enabled: boolean): boolean;
  getTokenBudgets(tokenId: string): string[];
  hasAccessToBudget(tokenId: string, budgetId: string, userId: string): boolean;
};

// ============================================
// Constants
// ============================================

const TOKEN_PREFIX = 'act_' as const;
const TOKEN_RANDOM_BYTES = 24 as const; // 24 bytes → 32 chars base64url → 192 bits of entropy
const DISPLAY_PREFIX_LENGTH = 12 as const; // "act_" + 8 chars, shown in UI as a recognizable hint

// ============================================
// Helper Functions
// ============================================

/**
 * Generate a secure random API token.
 * Format: act_<32 chars base64url>
 */
function generateToken(): string {
  return `${TOKEN_PREFIX}${crypto.randomBytes(TOKEN_RANDOM_BYTES).toString('base64url')}`;
}

/**
 * SHA-256 hash of a token, hex-encoded. Fast hashing is appropriate here because
 * tokens carry ~192 bits of entropy — slow hashing (bcrypt/argon2) exists to defend
 * low-entropy secrets like passwords, not high-entropy random tokens.
 */
function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// ============================================
// Service Implementation
// ============================================

export const apiTokenService: ApiTokenService = {
  /**
   * Create a new API token for a user.
   */
  async createToken(
    userId: string,
    name: string,
    budgetIds: string[] = [],
    expiresAt: number | null = null,
  ): Promise<CreateTokenResult> {
    const accountDb = getAccountDb() as WrappedDatabase;
    const token = generateToken();
    const tokenHash = hashToken(token);
    const displayPrefix = token.slice(0, DISPLAY_PREFIX_LENGTH);
    const tokenId = uuidv4();
    const createdAt = Math.floor(Date.now() / 1000);
    const expiration = expiresAt ?? TOKEN_EXPIRATION_NEVER;

    accountDb.transaction(() => {
      accountDb.mutate(
        `INSERT INTO api_tokens (id, user_id, name, token_hash, display_prefix, created_at, expires_at, enabled)
         VALUES (?, ?, ?, ?, ?, ?, ?, 1)`,
        [
          tokenId,
          userId,
          name,
          tokenHash,
          displayPrefix,
          createdAt,
          expiration,
        ],
      );

      for (const budgetId of budgetIds) {
        accountDb.mutate(
          `INSERT INTO api_token_budgets (token_id, file_id) VALUES (?, ?)`,
          [tokenId, budgetId],
        );
      }
    });

    return {
      id: tokenId,
      token,
      displayPrefix,
      name,
      budgetIds,
      createdAt,
      expiresAt: expiration,
    };
  },

  /**
   * Validate an API token and return the associated user context.
   */
  async validateToken(token: string): Promise<ValidateTokenResult | null> {
    if (!token || !token.startsWith(TOKEN_PREFIX)) {
      return null;
    }

    const accountDb = getAccountDb() as WrappedDatabase;
    const tokenHash = hashToken(token);

    const tokenRow = accountDb.first<ApiTokenRow>(
      `SELECT id, user_id, expires_at, enabled, last_used_at
       FROM api_tokens
       WHERE token_hash = ?`,
      [tokenHash],
    );

    if (!tokenRow) {
      return null;
    }

    if (!tokenRow.enabled) {
      return null;
    }

    const now = Math.floor(Date.now() / 1000);
    if (
      tokenRow.expires_at !== TOKEN_EXPIRATION_NEVER &&
      tokenRow.expires_at < now
    ) {
      return null;
    }

    // Throttle last_used_at writes to at most once per minute to reduce write load.
    const shouldUpdateLastUsed =
      !tokenRow.last_used_at || now - tokenRow.last_used_at > 60;
    if (shouldUpdateLastUsed) {
      accountDb.mutate(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, [
        now,
        tokenRow.id,
      ]);
    }

    const budgetRows = accountDb.all<ApiTokenBudgetRow>(
      `SELECT file_id FROM api_token_budgets WHERE token_id = ?`,
      [tokenRow.id],
    );

    return {
      userId: tokenRow.user_id,
      tokenId: tokenRow.id,
      budgetIds: budgetRows.map(row => row.file_id),
    };
  },

  /**
   * List all API tokens for a user (without revealing token values).
   */
  listTokens(userId: string): TokenListItem[] {
    const accountDb = getAccountDb() as WrappedDatabase;

    const tokens = accountDb.all<ApiTokenRow>(
      `SELECT id, name, display_prefix, created_at, last_used_at, expires_at, enabled
       FROM api_tokens
       WHERE user_id = ?
       ORDER BY created_at DESC`,
      [userId],
    );

    if (tokens.length === 0) {
      return [];
    }

    // Fetch all budgets for all tokens in a single query (avoids N+1).
    const tokenIds = tokens.map(t => t.id);
    const placeholders = tokenIds.map(() => '?').join(',');
    const allBudgets = accountDb.all<ApiTokenBudgetRow>(
      `SELECT token_id, file_id FROM api_token_budgets WHERE token_id IN (${placeholders})`,
      tokenIds,
    );

    const budgetsByToken = new Map<string, string[]>();
    for (const budget of allBudgets) {
      const existing = budgetsByToken.get(budget.token_id) || [];
      existing.push(budget.file_id);
      budgetsByToken.set(budget.token_id, existing);
    }

    return tokens.map(token => ({
      id: token.id,
      name: token.name,
      displayPrefix: token.display_prefix,
      createdAt: token.created_at,
      lastUsedAt: token.last_used_at,
      expiresAt: token.expires_at,
      enabled: Boolean(token.enabled),
      budgetIds: budgetsByToken.get(token.id) || [],
    }));
  },

  /**
   * Revoke (delete) an API token.
   */
  revokeToken(tokenId: string, userId: string): boolean {
    const accountDb = getAccountDb() as WrappedDatabase;

    const token = accountDb.first<{ id: string }>(
      `SELECT id FROM api_tokens WHERE id = ? AND user_id = ?`,
      [tokenId, userId],
    );

    if (!token) {
      return false;
    }

    accountDb.transaction(() => {
      accountDb.mutate(`DELETE FROM api_token_budgets WHERE token_id = ?`, [
        tokenId,
      ]);
      accountDb.mutate(`DELETE FROM api_tokens WHERE id = ?`, [tokenId]);
    });

    return true;
  },

  /**
   * Enable or disable an API token.
   */
  setTokenEnabled(tokenId: string, userId: string, enabled: boolean): boolean {
    const accountDb = getAccountDb() as WrappedDatabase;

    const result = accountDb.mutate(
      `UPDATE api_tokens SET enabled = ? WHERE id = ? AND user_id = ?`,
      [enabled ? 1 : 0, tokenId, userId],
    );

    return result.changes > 0;
  },

  /**
   * Get the budget IDs that a token has access to.
   */
  getTokenBudgets(tokenId: string): string[] {
    const accountDb = getAccountDb() as WrappedDatabase;

    const budgetRows = accountDb.all<ApiTokenBudgetRow>(
      `SELECT file_id FROM api_token_budgets WHERE token_id = ?`,
      [tokenId],
    );

    return budgetRows.map(row => row.file_id);
  },

  /**
   * Check if a token has access to a specific budget. If the token has no
   * explicit scopes, falls back to checking the user's own access.
   */
  hasAccessToBudget(
    tokenId: string,
    budgetId: string,
    userId: string,
  ): boolean {
    const accountDb = getAccountDb() as WrappedDatabase;

    const budgetScopes = accountDb.all<ApiTokenBudgetRow>(
      `SELECT file_id FROM api_token_budgets WHERE token_id = ?`,
      [tokenId],
    );

    if (budgetScopes.length === 0) {
      const userAccess = accountDb.first<{ 1: number }>(
        `SELECT 1 FROM user_access WHERE user_id = ? AND file_id = ?`,
        [userId, budgetId],
      );
      const fileOwner = accountDb.first<{ 1: number }>(
        `SELECT 1 FROM files WHERE id = ? AND owner = ?`,
        [budgetId, userId],
      );
      return Boolean(userAccess || fileOwner);
    }

    return budgetScopes.some(scope => scope.file_id === budgetId);
  },
};
