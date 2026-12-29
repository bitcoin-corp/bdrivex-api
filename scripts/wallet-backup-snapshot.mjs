// A consistent copy of the wallet backup database while the server is running, for the off-site copy. It never writes
// over a file, and checks the copy before saying it is good. The copies inside stay sealed by each wallet.
//   node scripts/wallet-backup-snapshot.mjs <DATA_DIR>/wallet-backup.db <new file>
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, existsSync } from 'node:fs';

const [from, to] = process.argv.slice(2);
if (!from || !to) { console.error('usage: wallet-backup-snapshot.mjs <database> <new file>'); process.exit(2); }
if (!existsSync(from)) { console.error('no such database'); process.exit(2); }
if (existsSync(to)) { console.error('the new file already exists'); process.exit(2); }
process.umask(0o077);
const db = new DatabaseSync(from, { readOnly: true });
db.prepare('VACUUM INTO ?').run(to);
db.close();
chmodSync(to, 0o600);
const copy = new DatabaseSync(to, { readOnly: true });
const ok = copy.prepare('PRAGMA integrity_check').get().integrity_check === 'ok';
const { n } = copy.prepare('SELECT COUNT(*) AS n FROM copies').get();
copy.close();
if (!ok) { console.error('the copy is damaged'); process.exit(1); }
console.log(`ok, ${n} sealed copies`);
