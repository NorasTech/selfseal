// Every store over one SQLite database: bun:sqlite's Database or node:sqlite's DatabaseSync.
// Creates its tables (prefixed) on first use; safe to call on every start.
import type { Account, AccountStore, ChallengeStore, SessionStore, VaultBlob, VaultStore } from "./server.js";

type Statement = { run(...params: unknown[]): unknown; get(...params: unknown[]): unknown };
/** The part of bun:sqlite / node:sqlite this needs. */
export type SqliteDatabase = { exec(sql: string): unknown; prepare(sql: string): Statement };

export type SqliteStore = ChallengeStore & SessionStore<string> & VaultStore<string> & AccountStore;

export function sqliteStore(db: SqliteDatabase, { prefix = "selfseal_" }: { prefix?: string } = {}): SqliteStore {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(prefix)) throw new TypeError("prefix must be a plain SQL identifier");
  const t = (name: string) => `${prefix}${name}`;
  // Several processes (a rolling deploy) share the file: readers don't block the writer, writers wait.
  db.exec("PRAGMA busy_timeout = 5000");
  db.exec("PRAGMA journal_mode = WAL");
  db.exec(`
    CREATE TABLE IF NOT EXISTS ${t("challenges")} (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ${t("challenges_expiry")} ON ${t("challenges")} (expires_at);
    CREATE TABLE IF NOT EXISTS ${t("retired_keys")} (account_id TEXT PRIMARY KEY, retired_at INTEGER NOT NULL);

    CREATE TABLE IF NOT EXISTS ${t("accounts")} (id TEXT PRIMARY KEY, account_id TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS ${t("sessions")} (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ${t("sessions_expiry")} ON ${t("sessions")} (expires_at);
    CREATE INDEX IF NOT EXISTS ${t("sessions_account")} ON ${t("sessions")} (account_id);
    CREATE TABLE IF NOT EXISTS ${t("vaults")} (credential_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, iv TEXT NOT NULL, ciphertext TEXT NOT NULL, created_at INTEGER NOT NULL);
  `);
  // Statements are prepared once; node:sqlite returns undefined and bun:sqlite null for no row.
  const q = (sql: string) => db.prepare(sql);
  const s = {
    pruneChallenges: q(`DELETE FROM ${t("challenges")} WHERE expires_at < ?`),
    saveChallenge: q(`INSERT OR REPLACE INTO ${t("challenges")} (nonce, expires_at) VALUES (?, ?)`),
    takeChallenge: q(`DELETE FROM ${t("challenges")} WHERE nonce = ? RETURNING expires_at`),
    pruneSessions: q(`DELETE FROM ${t("sessions")} WHERE expires_at <= ?`),
    saveSession: q(`INSERT INTO ${t("sessions")} (token_hash, account_id, expires_at) VALUES (?, ?, ?)`),
    findSession: q(`SELECT account_id FROM ${t("sessions")} WHERE token_hash = ? AND expires_at > ?`),
    deleteSession: q(`DELETE FROM ${t("sessions")} WHERE token_hash = ?`),
    createAccount: q(`INSERT INTO ${t("accounts")} (id, account_id, public_key, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (account_id) DO NOTHING RETURNING id`),
    findAccount: q(`SELECT id, account_id, public_key, created_at FROM ${t("accounts")} WHERE account_id = ?`),
    accountById: q(`SELECT id, account_id, public_key, created_at FROM ${t("accounts")} WHERE id = ?`),
    vaultOwner: q(`SELECT account_id FROM ${t("vaults")} WHERE credential_id = ?`),
    saveVault: q(`INSERT INTO ${t("vaults")} (credential_id, account_id, iv, ciphertext, created_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (credential_id) DO UPDATE SET iv = excluded.iv, ciphertext = excluded.ciphertext
      WHERE ${t("vaults")}.account_id = excluded.account_id`),
    begin: q("BEGIN IMMEDIATE"),
    commit: q("COMMIT"),
    rollback: q("ROLLBACK"),
    moveKey: q(`UPDATE ${t("accounts")} SET account_id = ?, public_key = ? WHERE id = ? AND account_id = ?
      AND NOT EXISTS (SELECT 1 FROM ${t("accounts")} WHERE account_id = ?)
      AND NOT EXISTS (SELECT 1 FROM ${t("retired_keys")} WHERE account_id = ?) RETURNING id`),
    retire: q(`INSERT OR IGNORE INTO ${t("retired_keys")} (account_id, retired_at) VALUES (?, ?)`),
    endSessions: q(`DELETE FROM ${t("sessions")} WHERE account_id = ?`),
    dropVaults: q(`DELETE FROM ${t("vaults")} WHERE account_id = ?`),
    isRetired: q(`SELECT 1 AS x FROM ${t("retired_keys")} WHERE account_id = ?`),
    vault: q(`SELECT iv, ciphertext FROM ${t("vaults")} WHERE credential_id = ?`),
  };
  type Row = Record<string, unknown> | null | undefined;
  const toAccount = (r: Row): Account | null =>
    r ? { id: String(r.id), accountId: String(r.account_id), publicKey: String(r.public_key), createdAt: Number(r.created_at) } : null;

  return {
    async saveChallenge(nonce, expiresAt, now) {
      s.pruneChallenges.run(now);
      s.saveChallenge.run(nonce, expiresAt);
    },
    async takeChallenge(nonce) {
      const r = s.takeChallenge.get(nonce) as Row;
      return r ? Number(r.expires_at) : null;
    },
    async saveSession(tokenHash, accountId, expiresAt, now) {
      s.pruneSessions.run(now);
      s.saveSession.run(tokenHash, accountId, expiresAt);
    },
    async findSession(tokenHash, now) {
      const r = s.findSession.get(tokenHash, now) as Row;
      return r ? String(r.account_id) : null;
    },
    async deleteSession(tokenHash) {
      s.deleteSession.run(tokenHash);
    },
    async deleteSessions(accountId) {
      s.endSessions.run(accountId);
    },
    async createAccount(a) {
      return !!(s.createAccount.get(a.id, a.accountId, a.publicKey, a.createdAt) as Row);
    },
    async findAccount(accountId) {
      return toAccount(s.findAccount.get(accountId) as Row);
    },
    async accountById(id) {
      return toAccount(s.accountById.get(id) as Row);
    },
    async rotateKey(id, from, to) {
      s.begin.run();
      try {
        if (!(s.moveKey.get(to.accountId, to.publicKey, id, from, to.accountId, to.accountId) as Row)) {
          s.rollback.run();
          return false;
        }
        s.retire.run(from, Date.now());
        s.endSessions.run(id);
        s.dropVaults.run(id);
        s.commit.run();
        return true;
      } catch (e) {
        try {
          s.rollback.run();
        } catch {
          // SQLite may have rolled back already (a failed COMMIT); the first error is the one to see.
        }
        throw e;
      }
    },
    async isRetired(accountId) {
      return !!(s.isRetired.get(accountId) as Row);
    },
    async vaultOwner(credentialId) {
      const r = s.vaultOwner.get(credentialId) as Row;
      return r ? String(r.account_id) : null;
    },
    async saveVault({ credentialId, iv, ciphertext }: VaultBlob, accountId, now) {
      s.saveVault.run(credentialId, accountId, iv, ciphertext, now);
    },
    async vault(credentialId) {
      const r = s.vault.get(credentialId) as Row;
      return r ? { iv: String(r.iv), ciphertext: String(r.ciphertext) } : null;
    },
  };
}
