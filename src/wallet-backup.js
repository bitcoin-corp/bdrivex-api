// Automatic wallet backup: keeps the newest sealed copies of what a wallet holds besides money (address book, notes,
// settings). The wallet seals each copy on the device with a key made from its owner's key; only ciphertext gets here.
//
//   POST /v1/wallet-backup { op, identityKey, timestamp, nonce, payload, signature }     (payload is a JSON string)
//     head   {}                          -> { n, at, size }            n: 0 when there was never a copy
//     get    { n? }                      -> { n, at, size, bundle }    the newest, or copy n. bundle: null when none
//     list   {}                          -> { n, copies: [{ n, at, size, shrunk }] }   newest first
//     put    { expect, bundle, shrunk? } -> { n } (= expect + 1)  |  409 { error: 'conflict', n }
//     delete {}                          -> { deleted: true, n }       every copy goes; the numbering carries on
//
// Every request, reads included, is signed by the identity key (BRC-43 [2,'bwallet backup'], keyID 'request 1',
// counterparty 'anyone') over the method, THIS server's origin and path, the op, the key, a timestamp, a one-time
// nonce and the SHA-256 of `payload`: the same shape as account syncing (yours-mobile site/lib/accountSync.js).
//
// The copies live in their own database file (DATA_DIR/wallet-backup.db), not among bDriveX's files: nothing that
// lists, deletes, prunes or mirrors files can reach them. Never log a request, a key or a body: only an error name.
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { ProtoWallet, Utils } from '@bsv/sdk';

export const PROTOCOL = [2, 'bwallet backup'];
export const KEY_ID = 'request 1';
export const PATH = '/v1/wallet-backup';
export const WINDOW_MS = 5 * 60_000;
/** A used nonce is remembered until its timestamp can't be accepted any more (up to a window ahead, then a window). */
export const NONCE_KEEP_MS = 2 * WINDOW_MS + 60_000;
/** Signed requests one key may make while its nonces are remembered (11 minutes). */
export const MAX_PER_KEY = 120;
export const MAX_BUNDLE = 4 * 1024 * 1024;
/** The whole request body. The bundle is JSON inside JSON, so its quotes are escaped on the way. */
export const MAX_BODY = MAX_BUNDLE + 256 * 1024;

const DAY = 86400_000;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const NONCE_RE = /^[0-9a-f]{32}$/;
const SIG_RE = /^[0-9a-f]{16,200}$/;
const OPS = new Set(['head', 'get', 'list', 'put', 'delete']);

/** The exact text the wallet signs. */
export const requestMessage = ({ origin, op, identityKey, timestamp, nonce, payloadHash }) =>
  ['bwallet-backup', 'v1', 'POST', origin, PATH, op, identityKey, String(timestamp), nonce, payloadHash].join('|');

/** Null when the request is well-formed, in time and signed by its key for this server; otherwise the error. */
async function verifyRequest(b, origin, now) {
  if (!OPS.has(b.op)) return 'bad-request';
  if (typeof b.identityKey !== 'string' || !PUBKEY_RE.test(b.identityKey)) return 'bad-key';
  if (typeof b.nonce !== 'string' || !NONCE_RE.test(b.nonce)) return 'bad-nonce';
  if (typeof b.payload !== 'string' || typeof b.signature !== 'string' || !SIG_RE.test(b.signature)) return 'bad-request';
  if (!Number.isSafeInteger(b.timestamp) || Math.abs(now - b.timestamp) > WINDOW_MS) return 'clock';
  const message = requestMessage({
    origin, op: b.op, identityKey: b.identityKey, timestamp: b.timestamp, nonce: b.nonce,
    payloadHash: createHash('sha256').update(b.payload, 'utf8').digest('hex'),
  });
  try {
    const { valid } = await new ProtoWallet('anyone').verifySignature({
      data: Utils.toArray(message, 'utf8'), signature: Utils.toArray(b.signature, 'hex'),
      protocolID: PROTOCOL, keyID: KEY_ID, counterparty: b.identityKey,
    });
    return valid ? null : 'bad-signature';
  } catch { return 'bad-signature'; }
}

const RECENT_MAX = 48, DAILY = 30, MONTHLY = 12, BEFORE_SHRUNK_MAX = 10, BEFORE_SHRUNK_DAYS = 90;
/** What one key's copies may add up to. Only wallets with very large copies ever meet it. */
export const BYTES_PER_KEY = 96 * 1024 * 1024;
/** In its first week; it grows by as much each week, so wallets made only to fill the store can't take much each. */
export const BYTES_NEW_KEY = 12 * 1024 * 1024;
const NEW_KEY_MS = 7 * DAY;
const budgetAt = (age, most) => Math.min(most, BYTES_NEW_KEY * (1 + Math.max(0, Math.floor(age / NEW_KEY_MS))));

/**
 * Which copies to keep. `copies`: [{ n, at, size, shrunk }]. Returns a Set of n.
 * In order of importance, while they fit in `budget` (the newest always stays):
 *   the newest · the last copy before each shrunk one, for 90 days · the last copy of each of the last 30 days ·
 *   the last of each of the last 12 months · everything from the last 24 hours, at most 48.
 */
export function copiesToKeep(copies, now, budget = BYTES_PER_KEY) {
  const c = [...copies].sort((a, b) => b.n - a.n);
  if (!c.length) return new Set();
  const keep = new Set([c[0].n]);
  let left = budget - c[0].size;
  const take = (x) => { if (!keep.has(x.n) && x.size <= left) { keep.add(x.n); left -= x.size; } };

  c.slice(1).filter((_, i) => c[i].shrunk && now - c[i].at <= BEFORE_SHRUNK_DAYS * DAY).slice(0, BEFORE_SHRUNK_MAX).forEach(take);

  const lastOfEach = (len, days, max) => {
    const seen = new Set();
    for (const x of c) {
      const label = new Date(x.at).toISOString().slice(0, len);
      if (now - x.at > days * DAY || seen.has(label) || seen.size === max) continue;
      seen.add(label);
      take(x);
    }
  };
  lastOfEach(10, DAILY, DAILY); // by day: 2026-12-29
  lastOfEach(7, 366, MONTHLY); // by month: 2026-12

  c.filter((x) => now - x.at <= DAY).slice(0, RECENT_MAX).forEach(take);
  return keep;
}

/** The store: one SQLite file. Everything here is synchronous, so each call is one step for the whole server. */
export function openBackupStore(file, { budget = BYTES_PER_KEY } = {}) {
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    PRAGMA secure_delete = ON;
    PRAGMA busy_timeout = 5000;
    -- The number of the newest copy ever written for a key. Kept when the copies are deleted, so a device that was
    -- away meets a conflict instead of quietly starting again from 1.
    CREATE TABLE IF NOT EXISTS heads (identity_key TEXT PRIMARY KEY, n INTEGER NOT NULL, since INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS copies (
      identity_key TEXT NOT NULL, n INTEGER NOT NULL, at INTEGER NOT NULL, size INTEGER NOT NULL,
      shrunk INTEGER NOT NULL DEFAULT 0, bundle TEXT NOT NULL,
      PRIMARY KEY (identity_key, n));
    CREATE TABLE IF NOT EXISTS nonces (
      identity_key TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
      PRIMARY KEY (identity_key, nonce)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS nonces_expiry ON nonces(expires_at);
  `);
  const q = (s) => db.prepare(s);
  const sql = {
    prune: q('DELETE FROM nonces WHERE expires_at < ?'),
    seen: q('SELECT 1 AS y FROM nonces WHERE identity_key = ? AND nonce = ?'),
    count: q('SELECT COUNT(*) AS n FROM nonces WHERE identity_key = ?'),
    nonce: q('INSERT INTO nonces (identity_key, nonce, expires_at) VALUES (?, ?, ?)'),
    head: q('SELECT n, since FROM heads WHERE identity_key = ?'),
    setHead: q('INSERT INTO heads (identity_key, n, since) VALUES (?1, ?2, ?3) ON CONFLICT(identity_key) DO UPDATE SET n = ?2'),
    list: q('SELECT n, at, size, shrunk FROM copies WHERE identity_key = ? ORDER BY n DESC'),
    get: q('SELECT n, at, size, bundle FROM copies WHERE identity_key = ? AND n = ?'),
    add: q('INSERT INTO copies (identity_key, n, at, size, shrunk, bundle) VALUES (?, ?, ?, ?, ?, ?)'),
    drop: q('DELETE FROM copies WHERE identity_key = ? AND n = ?'),
    dropAll: q('DELETE FROM copies WHERE identity_key = ?'),
    pages: q('PRAGMA page_count'),
    free: q('PRAGMA freelist_count'),
    pageSize: q('PRAGMA page_size'),
  };
  const tx = (fn) => {
    db.exec('BEGIN IMMEDIATE');
    try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
  };
  const headOf = (key) => sql.head.get(key)?.n ?? 0;
  return {
    /** 'ok', 'replay' or 'rate'. */
    use: (key, nonce, now) => tx(() => {
      sql.prune.run(now);
      if (sql.seen.get(key, nonce)) return 'replay';
      if (sql.count.get(key).n >= MAX_PER_KEY) return 'rate';
      sql.nonce.run(key, nonce, now + NONCE_KEEP_MS);
      return 'ok';
    }),
    head: headOf,
    /** When this key's first copy came, or null. Kept when the copies are deleted. */
    since: (key) => sql.head.get(key)?.since ?? null,
    list: (key) => sql.list.all(key).map((c) => ({ ...c, shrunk: !!c.shrunk })),
    get: (key, n) => sql.get.get(key, n) ?? null,
    put: (key, expect, bundle, shrunk, now) => tx(() => {
      const n = headOf(key);
      if (n !== expect) return { saved: false, n };
      const size = Buffer.byteLength(bundle, 'utf8');
      const prev = sql.list.all(key)[0];
      // The wallet says when its copy shrank; a copy under half the size of the last one counts even if it didn't.
      sql.add.run(key, n + 1, now, size, shrunk || (prev && size * 2 < prev.size) ? 1 : 0, bundle);
      sql.setHead.run(key, n + 1, now);
      const all = sql.list.all(key);
      const keep = copiesToKeep(all, now, budgetAt(now - sql.head.get(key).since, budget));
      for (const c of all) if (!keep.has(c.n)) sql.drop.run(key, c.n);
      return { saved: true, n: n + 1 };
    }),
    remove: (key) => {
      const n = tx(() => { sql.dropAll.run(key); return headOf(key); });
      db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); // empties the journal file, so the deleted copies aren't left in it
      return n;
    },
    /** Bytes in use (pages freed by deletes are used again, so they don't count). */
    bytes: () => (sql.pages.get().page_count - sql.free.get().freelist_count) * sql.pageSize.get().page_size,
    close: () => db.close(),
  };
}

/**
 * makeWalletBackup({ store, origin, now, roomFor }) -> handle(body) -> [status, json].
 * roomFor(bytes, isNew): false when the server is short of disk; then only `put` is refused, so copies can always be read.
 */
export function makeWalletBackup({ store, origin, now = () => Date.now(), roomFor = () => true }) {
  return async function handle(body) {
    const b = body && typeof body === 'object' ? body : {};
    const t = now();
    const bad = await verifyRequest(b, origin, t);
    if (bad === 'bad-request') return [400, { error: bad }];
    if (bad) return [401, { error: bad }];
    let p;
    try { p = JSON.parse(b.payload); } catch { p = null; }
    if (!p || typeof p !== 'object' || Array.isArray(p)) return [400, { error: 'bad-request' }];
    if (b.op === 'put') {
      if (!Number.isSafeInteger(p.expect) || p.expect < 0 || typeof p.bundle !== 'string' || !p.bundle) return [400, { error: 'bad-request' }];
      if (p.shrunk !== undefined && typeof p.shrunk !== 'boolean') return [400, { error: 'bad-request' }];
      if (Buffer.byteLength(p.bundle, 'utf8') > MAX_BUNDLE) return [413, { error: 'too-big' }];
    }
    if (b.op === 'get' && p.n !== undefined && !(Number.isSafeInteger(p.n) && p.n > 0)) return [400, { error: 'bad-request' }];
    const key = b.identityKey;
    const used = store.use(key, b.nonce, t);
    if (used === 'rate') return [429, { error: 'rate-limited' }];
    if (used !== 'ok') return [401, { error: 'replay' }];

    if (b.op === 'put') {
      // By age, not by having a copy: a tiny first copy must not open the space kept for wallets already here.
      const since = store.since(key);
      if (!(await roomFor(Buffer.byteLength(p.bundle, 'utf8'), since === null || t - since < NEW_KEY_MS))) return [503, { error: 'full' }];
      const r = store.put(key, p.expect, p.bundle, p.shrunk === true, t);
      return r.saved ? [200, { n: r.n }] : [409, { error: 'conflict', n: r.n }];
    }
    if (b.op === 'delete') return [200, { deleted: true, n: store.remove(key) }];
    const n = store.head(key);
    if (b.op === 'list') return [200, { n, copies: store.list(key) }];
    if (b.op === 'get' && p.n !== undefined) {
      const c = store.get(key, p.n);
      return c ? [200, c] : [404, { error: 'not-found' }];
    }
    // The newest. After a delete there is a number but no copy: size 0, and the next put expects that number.
    const c = n ? store.get(key, n) : null;
    const { bundle = null, ...head } = c ?? { n, at: null, size: 0 };
    return [200, b.op === 'get' ? { ...head, bundle } : head];
  };
}
