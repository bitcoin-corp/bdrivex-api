// The automatic wallet backup: what is kept, the signed requests, and the route on a real server on a temp data dir.
//   node test/wallet-backup.mjs
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { request } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { PrivateKey, ProtoWallet } from '@bsv/sdk';
import { copiesToKeep, makeWalletBackup, openBackupStore, requestMessage, KEY_ID, MAX_BUNDLE, MAX_PER_KEY, NONCE_KEEP_MS, PROTOCOL, WINDOW_MS } from '../src/wallet-backup.js';

const here = dirname(fileURLToPath(import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'bdrivex-backup-'));
let failures = 0;
const ok = (cond, what) => { console.log(`${cond ? '  ok ' : '  FAIL'} ${what}`); if (!cond) failures++; };
const is = (a, b, what) => ok(JSON.stringify(a) === JSON.stringify(b), JSON.stringify(a) === JSON.stringify(b) ? what : `${what}: got ${JSON.stringify(a)?.slice(0, 200)}`);

const person = async () => {
  const w = new ProtoWallet(PrivateKey.fromRandom());
  return { w, key: (await w.getPublicKey({ identityKey: true })).publicKey };
};
const ORIGIN = 'https://files.test';
async function signed(who, op, payload, { at, origin = ORIGIN, nonce = randomBytes(16).toString('hex'), protocolID = PROTOCOL, key = who.key } = {}) {
  const p = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const message = requestMessage({ origin, op, identityKey: key, timestamp: at, nonce, payloadHash: createHash('sha256').update(p).digest('hex') });
  const { signature } = await who.w.createSignature({ protocolID, keyID: KEY_ID, counterparty: 'anyone', data: [...Buffer.from(message)] });
  return { op, identityKey: key, timestamp: at, nonce, payload: p, signature: Buffer.from(signature).toString('hex') };
}

// ---- what is kept
console.log('what is kept');
const H = 3600_000, D = 24 * H, T0 = Date.UTC(2026, 11, 29, 12);
{
  is([...copiesToKeep([], T0)], [], 'nothing from nothing');
  // One every 20 minutes for 400 days, thinned after each one, as the server does.
  let kept = [], n = 0;
  for (let t = T0 - 400 * D; t <= T0; t += 20 * 60_000) {
    kept.push({ n: ++n, at: t, size: 20_000, shrunk: false });
    const k = copiesToKeep(kept, t);
    kept = kept.filter((c) => k.has(c.n));
  }
  const days = new Set(kept.map((c) => new Date(c.at).toISOString().slice(0, 10)));
  const months = new Set(kept.map((c) => new Date(c.at).toISOString().slice(0, 7)));
  ok(kept.some((c) => c.n === n), 'the newest is there');
  ok([...Array(30)].every((_, i) => days.has(new Date(T0 - i * D).toISOString().slice(0, 10))), 'one for each of the last 30 days');
  is(months.size, 12, 'one for each of 12 months');
  is(kept.filter((c) => T0 - c.at <= D).length, 48, '48 from the last day');
  ok(kept.length < 100, `${kept.length} in all`);

  const lone = [{ n: 7, at: T0 - 900 * D, size: 10, shrunk: false }];
  ok(copiesToKeep(lone, T0).has(7), 'a wallet left alone for years keeps its newest');
  const held = [{ n: 1, at: T0 - 60 * D, size: 9000, keep_until: T0 + 1 }, { n: 2, at: T0 - 60 * D + 1, size: 100, keep_until: 0 }, { n: 3, at: T0, size: 100, keep_until: 0 }];
  ok(copiesToKeep(held, T0).has(1) && !copiesToKeep(held, T0 + 2).has(1), 'a held copy stays until its time is up, and not for ever');
  const big = [...Array(60)].map((_, i) => ({ n: i + 1, at: T0 - (60 - i) * 60_000, size: 4_000_000, shrunk: false }));
  const k = copiesToKeep(big, T0, 40_000_000);
  ok(k.has(60) && k.size === 10, 'large copies stay inside the budget, newest first');
  ok(copiesToKeep([{ n: 1, at: T0, size: 99, shrunk: false }], T0, 10).has(1), 'the newest stays even past the budget');
}

// ---- the signed requests
console.log('signed requests');
{
  let clock = T0;
  const store = openBackupStore(join(dir, 'unit.db'));
  let room = 'ok', asked;
  const handle = makeWalletBackup({ store, origin: ORIGIN, now: () => clock, roomFor: (...x) => { asked = x; return room; } });
  const a = await person(), b = await person();
  const ask = async (who, op, payload = {}, o = {}) => handle(await signed(who, op, payload, { at: clock, ...o }));

  is(await ask(a, 'head'), [200, { n: 0, at: null, size: 0, deleted: false }], 'no copy yet');
  is(await ask(a, 'get'), [200, { n: 0, at: null, size: 0, deleted: false, bundle: null }], 'nothing to get');
  is(await ask(a, 'put', { expect: 0, bundle: 'one' }), [200, { n: 1 }], 'the first copy is number 1');
  is(asked, [3, true], 'a first copy is counted as a new wallet');
  is(await ask(a, 'put', { expect: 0, bundle: 'other' }), [409, { error: 'conflict', n: 1 }], 'a device that had not seen it meets a conflict');
  is((await ask(a, 'get'))[1], { n: 1, at: T0, size: 3, deleted: false, bundle: 'one' }, 'and changed nothing');
  is(await ask(a, 'put', { expect: 5, bundle: 'x' }), [409, { error: 'conflict', n: 1 }], 'a number from the future is a conflict too');
  is(await ask(b, 'get'), [200, { n: 0, at: null, size: 0, deleted: false, bundle: null }], 'another wallet sees nothing of it');
  is(await ask(b, 'get', { n: 1 }), [404, { error: 'not-found' }], 'nor by asking for the number');

  clock += H;
  await ask(a, 'put', { expect: 1, bundle: 'z'.repeat(60_000) });
  await ask(a, 'put', { expect: 2, bundle: 'small' });
  await ask(a, 'put', { expect: 3, bundle: 'small2', shrunk: true });
  is((await ask(a, 'list'))[1].copies.map((c) => [c.n, c.size, c.shrunk]), [[4, 6, true], [3, 5, true], [2, 60_000, false], [1, 3, false]], 'the list, with a sudden drop marked even when the wallet did not say so');
  is((await ask(a, 'get', { n: 2 }))[1].bundle.length, 60_000, 'an older copy by its number');

  const again = await signed(a, 'delete', {}, { at: clock });
  is(await handle(again), [200, { deleted: true, n: 5 }], 'delete');
  is(await ask(a, 'list'), [200, { n: 5, copies: [] }], 'every copy went');
  is(await ask(a, 'get'), [200, { n: 5, at: null, size: 0, deleted: true, bundle: null }], 'and it says so');
  is(await ask(a, 'put', { expect: 0, bundle: 'x' }), [409, { error: 'conflict', n: 5 }], 'an old device does not bring it back by accident');
  is(await ask(a, 'put', { expect: 4, bundle: 'x' }), [409, { error: 'conflict', n: 5 }], 'nor one that was up to date');
  is(await ask(a, 'delete'), [200, { deleted: true, n: 5 }], 'deleting nothing changes nothing');
  is(await ask(a, 'put', { expect: 5, bundle: 'fresh' }), [200, { n: 6 }], 'one that knows can start again');
  is(await handle(again), [401, { error: 'replay' }], 'the delete can’t be sent twice');
  clock += NONCE_KEEP_MS + 1;
  is(await handle(again), [401, { error: 'clock' }], 'nor later, once its nonce is forgotten');
  is((await ask(a, 'get'))[1].bundle, 'fresh', 'the copy is still there');

  is(await ask(a, 'head', {}, { origin: 'https://other.test' }), [401, { error: 'bad-signature' }], 'signed for another server');
  is(await ask(a, 'head', {}, { protocolID: [2, 'bwallet account sync'] }), [401, { error: 'bad-signature' }], 'signed for account syncing');
  is(await ask(b, 'get', {}, { key: a.key }), [401, { error: 'bad-signature' }], 'signed by somebody else');
  for (const [k, v] of [['op', 'get'], ['payload', '{"n":1}'], ['nonce', '0'.repeat(32)], ['timestamp', clock + 1]])
    is(await handle({ ...(await signed(a, 'head', {}, { at: clock })), [k]: v }), [401, { error: 'bad-signature' }], `changing ${k} breaks it`);
  is(await ask(a, 'head', {}, { at: clock - WINDOW_MS - 1 }), [401, { error: 'clock' }], 'too old');
  is(await ask(a, 'head', {}, { at: clock + WINDOW_MS + 1 }), [401, { error: 'clock' }], 'too new');
  for (const body of [null, [], 'x', {}, { op: 'head' }, { op: '__proto__' }]) ok([400, 401].includes((await handle(body))[0]), `rubbish refused: ${JSON.stringify(body)}`);
  for (const p of ['null', '[]', 'x', { expect: -1, bundle: 'x' }, { expect: 5 }, { expect: 5, bundle: '' }, { expect: 5, bundle: 'x', shrunk: 1 }, { expect: '5', bundle: 'x' }])
    is((await ask(a, 'put', p))[0], 400, `bad put refused: ${JSON.stringify(p)}`);
  is((await ask(a, 'get', { n: 0 }))[0], 400, 'bad number refused');
  is(await ask(a, 'put', { expect: 5, bundle: 'x'.repeat(MAX_BUNDLE + 1) }), [413, { error: 'too-big' }], 'over 4 MB refused');
  is(await ask(a, 'put', { expect: 6, bundle: 'x'.repeat(MAX_BUNDLE) }), [200, { n: 7 }], 'exactly 4 MB fits');
  // Saved one at a time, thinned each time, as the server does.
  const steady = async (sizes, every, o = {}) => {
    const w = await person();
    let n = 0;
    for (const s of sizes) { await ask(w, 'put', { expect: n++, bundle: 'x'.repeat(s), ...(o[n] ?? {}) }); clock += every; }
    return { w, n, left: (await ask(w, 'list'))[1].copies.map((c) => c.n) };
  };
  ok((await steady([60_000, ...Array(120).fill(40_000)], 5 * 60_000, { 2: { shrunk: true } })).left.includes(1), 'the copy before a shrunk one outlives 120 more');
  ok((await steady([3_900_000, 1_500_000, ...Array(20).fill(1_600_000)], 5 * 60_000)).left.includes(1), 'in a new wallet’s first week too');
  ok((await steady([44_000, 22_000, ...Array(60).fill(22_000)], 5 * 60_000)).left.includes(1), 'and for a small address book that empties');
  ok((await steady([...Array(12)].map((_, i) => 2_000_000 >> i).concat(Array(60).fill(500)), 5 * 60_000, Object.fromEntries([...Array(11)].map((_, i) => [i + 2, { shrunk: true }])))).left.includes(1), 'and after eleven shrinks in a row');
  // A full store.
  const e = await steady(Array(10).fill(200_000), 60_000);
  room = 'tight';
  is(await ask(e.w, 'put', { expect: 10, bundle: 'y'.repeat(300_000) }), [200, { n: 11 }], 'full: a wallet still saves inside what it has');
  ok((await ask(e.w, 'list'))[1].copies.reduce((x, c) => x + c.size, 0) <= 2_000_000, 'its own older copies make way');
  is((await steady([200_000], 1)).n, 1, 'full: a new wallet has a small space');
  is(await ask(await person(), 'put', { expect: 0, bundle: 'y'.repeat(300_000) }), [503, { error: 'full' }], 'but not a large one');
  room = 'none';
  is(await ask(await person(), 'put', { expect: 0, bundle: 'x' }), [503, { error: 'full' }], 'really full: nothing new');
  is((await ask(e.w, 'put', { expect: 11, bundle: 'y'.repeat(200_000) }))[0], 200, 'but those here go on saving');
  is((await ask(a, 'get'))[0], 200, 'but reading works');
  room = 'ok';

  const c = await person();
  let last;
  for (let i = 0; i <= MAX_PER_KEY; i++) last = await ask(c, 'head');
  is(last, [429, { error: 'rate-limited' }], `${MAX_PER_KEY} requests, then wait`);
  is((await ask(b, 'head'))[0], 200, 'another wallet is not held up');
  clock += NONCE_KEEP_MS + 1;
  is((await ask(c, 'head'))[0], 200, 'and it passes');
  const d = await person(), four = 'é'.repeat(MAX_BUNDLE / 2);
  for (let i = 0; i < 5; i++) await ask(d, 'put', { expect: i, bundle: four });
  is(asked, [MAX_BUNDLE, true], 'still a new wallet after five copies, and real bytes are counted, not letters');
  is((await ask(d, 'list'))[1].copies.map((x) => x.n), [5, 4, 3], 'a new wallet keeps 12 MB in its first week');
  clock += 7 * D;
  for (let i = 5; i < 9; i++) await ask(d, 'put', { expect: i, bundle: four });
  is((await ask(d, 'list'))[1].copies.map((x) => x.n), [9, 8, 7, 6, 5], 'and more after that');
  is(asked[1], false, 'a week on it is no longer new');
  for (let i = 9; i < 40; i++) await ask(d, 'put', { expect: i, bundle: four });
  is((await ask(d, 'list'))[1].copies.length, 6, '24 MB in its second week');
  clock += 70 * D;
  for (let i = 40; i < 70; i++) await ask(d, 'put', { expect: i, bundle: four });
  is((await ask(d, 'list'))[1].copies.length, 24, 'and never over 96 MB');
  store.close();
  const re = openBackupStore(join(dir, 'unit.db'));
  is(re.head(a.key), 7, 'still there after a restart');
  re.close();
}

// ---- the route
console.log('the route');
const servers = [], P = 20_000 + (process.pid % 20_000); // its own ports, so two runs at once don't meet

process.on('exit', () => { servers.forEach((s) => s.kill()); rmSync(dir, { recursive: true, force: true }); });
async function serve(port, extra) {
  const base = `http://127.0.0.1:${port}`;
  let log = '';
  const s = spawn(process.execPath, [join(here, '../src/server.js')], {
    env: { PATH: process.env.PATH, PORT: String(port), DATA_DIR: join(dir, String(port)), ALLOWED_ORIGINS: 'https://bdrivex.com', TRUST_PROXY: '1', ...extra },
  });
  servers.push(s);
  for (const o of [s.stdout, s.stderr]) o.on('data', (d) => { log += d; });
  for (let i = 0; ; i++) { try { await fetch(base + '/health'); break; } catch { if (i > 50) throw new Error('server did not start: ' + log); await new Promise((r) => setTimeout(r, 100)); } }
  return { base, log: () => log, post: (body, h = {}) => fetch(base + '/v1/wallet-backup', { method: 'POST', headers: { 'content-type': 'application/json', origin: 'chrome-extension://abc', ...h }, body: typeof body === 'string' ? body : JSON.stringify(body) }) };
}
{
  const off = await serve(P, {});
  const who = await person();
  const r = await off.post(await signed(who, 'head', {}, { at: Date.now(), origin: off.base }));
  is([r.status, await r.json()], [503, { error: 'not-available' }], 'off unless switched on');
  ok(!existsSync(join(dir, String(P), 'wallet-backup.db')), 'and no database is made');

  const on = await serve(P + 1, { WALLET_BACKUP_ENABLED: '1', WALLET_BACKUP_MIN_FREE_BYTES: '1', WALLET_BACKUP_TIDY_MS: '100', WALLET_BACKUP_IDLE_MS: '900', WALLET_BACKUP_BYTES_PER_IP_HOUR: String(9 * 2 ** 20) });
  const ask = async (op, payload = {}, h) => { const x = await on.post(await signed(who, op, payload, { at: Date.now(), origin: on.base }), h); return [x.status, await x.json(), x.headers]; };
  const bundle = JSON.stringify({ kind: 'bwallet-backup', ct: 'SEALED-' + 'A'.repeat(3_900_000) });
  const put = await ask('put', { expect: 0, bundle });
  is(put.slice(0, 2), [200, { n: 1 }], 'a large copy goes in');
  is(put[2].get('access-control-allow-origin'), '*', 'from any wallet origin');
  is(put[2].get('cache-control'), 'no-store', 'never cached');
  ok((await ask('get'))[1].bundle === bundle, 'and comes back the same');
  const pre = await fetch(on.base + '/v1/wallet-backup', { method: 'OPTIONS', headers: { origin: 'capacitor://localhost', 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type' } });
  ok(pre.status === 204 && pre.headers.get('access-control-allow-origin') === '*', 'the browser’s first question is answered');
  is((await on.post('{')).status, 400, 'bad JSON');
  is((await on.post('x'.repeat(5 * 2 ** 20))).status, 413, 'an oversize body is refused');
  is((await fetch(on.base + '/v1/wallet-backup')).status, 404, 'POST only');
  is((await ask('put', { expect: 1, bundle }))[0], 200, 'a second copy');
  is((await ask('put', { expect: 2, bundle }, { 'x-forwarded-for': '9.9.9.9' }))[0], 200, 'another address has its own allowance');
  is((await ask('put', { expect: 3, bundle: 'x' }, { 'x-forwarded-for': '1.2.3.4, 9.9.9.9' }))[0], 200, 'small ones still fit');
  is((await ask('put', { expect: 4, bundle }, { 'x-forwarded-for': '5.6.7.8, 9.9.9.9' }))[0], 200, 'the second large one from there');
  is((await ask('put', { expect: 5, bundle }, { 'x-forwarded-for': '7.7.7.7, 9.9.9.9' }))[0], 429, 'too much from one address, whatever it claims to be');
  is((await ask('get', {}, { 'x-forwarded-for': '9.9.9.9' }))[0], 200, 'which can still read');
  const v6 = [];
  for (const a of ['2001:db8:1:2::1', '2001:db8:1:2:aaaa::2', '2001:0db8:1:2:3:4:5:6', '2001:db8:1:3::1']) {
    const n = (await ask('head'))[1].n;
    v6.push((await ask('put', { expect: n, bundle }, { 'x-forwarded-for': a }))[0]);
  }
  is(v6, [200, 200, 429, 200], 'one IPv6 household counts as one address, its neighbour does not');
  ok(![who.key, 'SEALED'].some((x) => on.log().includes(x)), 'nothing about the wallet in the log');

  const snap = join(dir, 'snap.db'), db = join(dir, String(P + 1), 'wallet-backup.db'), run = () => spawnSync(process.execPath, [join(here, '../scripts/wallet-backup-snapshot.mjs'), db, snap], { encoding: 'utf8' });
  const one = run();
  ok(one.status === 0 && /^ok, \d+ sealed/m.test(one.stdout), `a snapshot while it runs: ${one.stdout.trim()}${one.stderr.replace(/.*ExperimentalWarning[^]*/, '')}`);
  ok(run().status === 2, 'it never writes over a file');
  const s = openBackupStore(snap);
  ok(s.get(who.key, s.head(who.key)).bundle === bundle, 'the snapshot opens and holds the copy');
  s.close();
  // A delete while a snapshot is reading must not hold up the server, and is tidied once the snapshot ends.
  const reader = new DatabaseSync(db, { readOnly: true });
  reader.exec('BEGIN'); reader.prepare('SELECT COUNT(*) FROM copies').get();
  const t0 = Date.now();
  await ask('delete');
  await new Promise((r) => setTimeout(r, 300));
  await fetch(on.base + '/health');
  ok(Date.now() - t0 < 1500, `a delete during a snapshot holds nobody up (${Date.now() - t0} ms)`);
  reader.exec('COMMIT'); reader.close();
  await new Promise((r) => setTimeout(r, 500));
  ok(![db, `${db}-wal`].some((f) => existsSync(f) && readFileSync(f).includes('SEALED-AAAA')), 'deleted copies are wiped from the database and its journal');

  // Requests that start and then send nothing: cut off, and nobody else waits for them.
  const send = (from, body, end) => { const q = request(on.base + '/v1/wallet-backup', { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': 4_200_000, 'x-forwarded-for': from } }); const p = new Promise((r) => { q.on('response', (x) => { x.resume(); r(x.statusCode); }); q.on('error', () => r('cut')); }); q.write(body); if (end) q.end(); return p; };
  const slow = [...Array(100)].map(() => send('6.6.6.6', '{'));
  await new Promise((r) => setTimeout(r, 100));
  is((await ask('head', {}, { 'x-forwarded-for': '6.6.6.6' }))[0], 200, 'a hundred stalled requests don’t hold up even their own address');
  is([...new Set(await Promise.all(slow))], ['cut'], 'and are cut off');
  const bits = request(on.base + '/v1/wallet-backup', { method: 'POST', headers: { 'content-type': 'application/json' } });
  const answer = new Promise((r) => bits.on('response', (x) => { let t = ''; x.on('data', (d) => { t += d; }).on('end', () => r([x.statusCode, t])); }));
  const small = JSON.stringify(await signed(who, 'put', { expect: (await ask('head'))[1].n, bundle: 'é'.repeat(50_000) }, { at: Date.now(), origin: on.base }));
  for (const b = Buffer.from(small); ;) { for (let i = 0; i < b.length; i += 997) { bits.write(b.subarray(i, i + 997)); if (i % 9970 === 0) await new Promise((r) => setImmediate(r)); } break; }
  bits.end();
  is((await answer)[0], 200, 'a copy sent in many small pieces is put together exactly');
  const heavy = await Promise.all([...Array(20)].map(() => send('7.7.7.7', 'x'.repeat(4_100_000))));
  ok(heavy.includes(429) && heavy.includes('cut'), 'one address can only have 64 MB waiting');
  is((await ask('head'))[0], 200, 'others are not held up');

  const full = await serve(P + 2, { WALLET_BACKUP_ENABLED: '1', WALLET_BACKUP_MIN_FREE_BYTES: String(2 ** 52) });
  const f = await full.post(await signed(who, 'put', { expect: 0, bundle: 'x' }, { at: Date.now(), origin: full.base }));
  is([f.status, await f.json()], [503, { error: 'full' }], 'a nearly full disk takes no new copies');
}
console.log(failures ? `\n${failures} FAILED` : '\nall passed');
process.exit(failures ? 1 : 0);
