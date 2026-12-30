# bdrivex-api

Storage API behind bdrivex.com. It holds **opaque ciphertext only**: files are sealed in the browser and the key travels
in the share link's `#fragment`, which browsers never send to a server.

```sh
pnpm install
pnpm dev                          # http://127.0.0.1:8787, data in ./data, dev origins 127.0.0.1:5173, sign-up open
                                  # (sharing is invite-only unless .env.local has SHARING=open or your key in ALLOWED_KEYS)
pnpm test [file]                  # end to end with the site's client code (sign in, upload, resume, link, download)
node scripts/dev-session.mjs      # a throwaway-key session for testing /send without a wallet
```

Node 22.13+ (`node:sqlite`), no native dependencies. Metadata in `DATA_DIR/bdrivex.db`, blobs in
`DATA_DIR/blobs/aa/bb/<sha256>`. Settings: `.env.example`.

## Auth

1. `POST /v1/auth/challenge {identityKey?}` with an `Origin` from a b*X site (the `BX_SITES` list in `src/server.js`, plus
   `ALLOWED_ORIGINS`) returns `{nonce, message, protocolID, keyID, expiresAt}`.
   `identityKey` is optional (connect 0.5.5+): without it the wallet can give the key and the signature in one sheet, and
   step 3 binds the key claimed there; the signature must still be from exactly that key.
2. The wallet signs `message`: `createSignature({protocolID, keyID, counterparty: 'anyone', data: utf8(message)})`.
   In a browser, `signInWithBwalletX` from `@bwalletx/connect` does steps 1 and 2.
3. `POST /v1/auth/verify {identityKey, nonce, signature}` (same Origin) returns `{token, identityKey, expiresAt, scope}`.
4. Send `Authorization: Bearer <token>` on every authenticated call.

Tokens last 7 days and carry `aud` (the origin they were signed for: a request with a different `Origin` is refused),
`sid` (revoked by sign-out) and `gen` (bumped by sign-out-everywhere). Agents and CLIs send no `Origin`.
**One account on every b*X site** (owner, 12 Dec 2026): a wallet is the same bDriveX user whichever b*X site signs it
in (brecordx.com, bchatx.com, bwalletx.com…); each token still works only on its own site. Sign-up is open by default
everywhere; `SIGNUP=invite` (only `ALLOWED_KEYS`) is kept as an emergency switch. `ALLOWED_ORIGINS` adds origins to
the b*X list and never removes one. Add new b*X sites to `BX_SITES` (exact domains only: look-alikes such as b3dx.com
are someone else's).
A wallet that isn't admitted but is the recipient of a live link (v1.2) gets a **recipient session** instead
(`scope: 'recipient'`, 1 day, rate-limited): it can read links addressed to it and sign out, nothing else.

Sharing has its own switch, so sign-up can open for private storage first. `SHARING=invited` (the default, in every
environment) lets only `ALLOWED_KEYS` make or bind links (`POST /v1/links`, `PUT /v1/links/:id/recipient`), even with
`SIGNUP=open`; anyone else gets 403 `{error: "sharing_invite_only", message: "Sharing links are invite-only for now.
Your storage works as normal."}`. `SHARING=open` lets any signed-in wallet make links. Links that already exist keep
opening, and their owner can still switch them off, whichever way it is set.

## Routes

| Method | Path | Auth | Body / headers | Returns |
|---|---|---|---|---|
| POST | `/v1/auth/challenge` | Origin | `{identityKey?}` | challenge |
| POST | `/v1/auth/verify` | Origin | `{identityKey, nonce, signature}` | `{token, identityKey, expiresAt}` |
| POST | `/v1/auth/signout` | yes (also recipient) | | 204, this token stops working |
| POST | `/v1/auth/signout-all` | yes (also recipient) | | 204, every token for this wallet stops working |
| GET | `/v1/me` | yes | | `{identityKey, usage: {bytes, files, pending, quota, maxFile}}` |
| POST | `/v1/uploads` | yes | `{size}` sealed bytes | 201 `{id, size, offset: 0, chunkMax}` |
| GET/HEAD | `/v1/uploads/:id` | yes | | `{id, size, offset}` + `Upload-Offset` |
| PATCH | `/v1/uploads/:id` | yes | `Upload-Offset: n`, body = the next bytes (at most 32 MB) | 204 + `Upload-Offset` |
| POST | `/v1/uploads/:id/complete` | yes | `{sha256, meta}` | `{hash, size}`; 422 if the server's hash differs |
| DELETE | `/v1/uploads/:id` | yes | | 204 |
| PUT | `/v1/blobs/:sha256` | yes | body (at most 64 MB), optional `X-Bdx-Meta` | 201 `{hash, size}`; 422 on mismatch |
| GET/HEAD | `/v1/blobs/:sha256` | yes (owner) | `Range` ok | ciphertext |
| GET | `/v1/files` | yes | | `{files: [{hash, size, meta, keyWrap, createdAt, links: [{id, createdAt, expiresAt, revokedAt, downloads, reported, bound, recipient, recipientLabel, ready}]}], usage}` |
| PUT | `/v1/files/:sha256/key` | yes (owner) | `{keyWrap}` base64url, at most 1 KB; `null` clears | 204 |
| DELETE | `/v1/files/:sha256` | yes | | 204; its links go too, and the blob if nobody else holds it |
| POST | `/v1/links` | yes (sharing) | `{hash, ttl?, recipient?, recipientLabel?, recipientWrap?, senderKey?}` ttl in seconds, default and max 30 days | 201 `{id, createdAt, expiresAt, bound}` |
| PUT | `/v1/links/:id/recipient` | yes (owner, sharing) | `{recipient, recipientWrap, recipientLabel?}` | 204; 409 if the link is already for someone else |
| DELETE | `/v1/links/:id` | yes | | 204, switched off |
| GET | `/v1/s/:id` | public | optional session | `{id, size, meta, createdAt, expiresAt}`; bound links: see below; 404 off or reported, 410 expired |
| GET/HEAD | `/v1/s/:id/blob` | public; bound: recipient only | `Range` ok | ciphertext; bound links 403 to anyone but the recipient |
| POST | `/v1/s/:id/report` | public; bound: recipient only | `{reason}` | 204, the link is switched off at once |
| GET | `/health` | public | | `{ok: true}` |

Errors are `{error: "<sentence for a person>"}` with the HTTP status. 429 carries `Retry-After`. A refusal a client
should tell apart comes as `{error: "<code>", message: "<sentence>"}`: so far only `sharing_invite_only` (403).

## Limits (defaults, all set by env)

1 GB stored per wallet (`QUOTA_BYTES`, more for named wallets via `QUOTA_OVERRIDES`), 2 GB per file, links up to 30
days, 10 GB uploaded per wallet per day, 50 GB of link downloads per sender per day, and request limits per IP and per
wallet on sign-in, uploads, link creation, downloads and reports.

New uploads, and each further chunk, get a 507 when less than `DISK_MIN_FREE_BYTES` (8 GB) of the disk would be left. An
upload paused that way carries on once there is room. Reading, links and deleting go on as usual.

## BDX1 sealed format (for other clients)

Defined in `bdrivex-site/js/bdx-crypto.js`, with the client in `js/bdx-client.js`.

- 16-byte header: `BDX1` | version 1 | log2(segment size) = 20 | 3 zero bytes | 7-byte random prefix.
- Plaintext is cut into 1 MiB segments. The last segment may be short or empty, so an empty file has one segment.
- Each segment is sealed with AES-256-GCM. IV = prefix | u32 big-endian segment index | 1 for the last segment, else 0. AAD = the header.
- `meta` = base64url(header | AES-GCM of `{name, type, size}` JSON, padded to 256 bytes), with IV = prefix | ffffffff | 2.
- One random 256-bit key per file. The share link is `https://bdrivex.com/s/<linkId>#k=<base64url key>`.

## Wallet-wrapped file keys (v1.1)

So the owner can open their files from any device, the site asks the owner's wallet to wrap each file key to itself
and stores the wrap with `PUT /v1/files/:sha256/key`. It comes back only to the owner, in `GET /v1/files`, and never
appears on a share link.

- `keyWrap` = base64url of `wallet.encrypt({ plaintext: key (32 bytes), protocolID: [1, 'bdrivex file key'], keyID: <file sha256>, counterparty: 'self' })` (BRC-2).
- Open it with `wallet.decrypt` and the same arguments. Security level 1, so a wallet asks once per site, not once per file.
- `wrapKey`, `unwrapKey` and `saveKeyWrap` in `bdrivex-site/js/bdx-client.js` do this with any BRC-100 wallet.
- Like everything else here, the wrap is opaque to the server: only the owner's wallet can open it.

## Links sent to one person (v1.2)

A link can be bound to one wallet. Its URL has no `#k`: the file key travels wrapped for the recipient instead.

- `recipient`: the recipient's identity key (66 hex, `02`/`03`). The site finds it with paymail `pki` in the browser
  (pay.bwallet.space for `@bwalletx.com`, the paymail's own `.well-known/bsvalias` otherwise), never through this server.
- `recipientWrap` = base64url of the **sender's** `wallet.encrypt({ plaintext: key, protocolID: [2, 'bdrivex share'], keyID: '<file sha256>.<link id>', counterparty: <recipient identity key> })`.
  The recipient opens it with `wallet.decrypt({ ciphertext, protocolID: [2, 'bdrivex share'], keyID, counterparty: <sender identity key> })`
  and checks it is 32 bytes. Security level 2: the derivation is bound to the counterparty.
- Since the key ID needs the link id: `POST /v1/links {hash, ttl, recipient}` first, then `PUT /v1/links/:id/recipient {recipient, recipientWrap}`.
  Until the wrap is in place the recipient gets 409. A link's recipient is set once and can't be changed.
- `recipientLabel` (the `$handle` or paymail the sender typed) is shown only to the sender, in `GET /v1/files`.
- The sender is always the link's owner (`senderKey`, if sent, must be the owner's own key).
- `GET /v1/s/:id` for anyone but the recipient: `{id, bound: true, forYou: false, to: null, from: <sender key>, size, createdAt, expiresAt}`:
  no meta, no wrap, no hash, nothing about the recipient. Signed in as the recipient it adds `{forYou: true, hash, meta, senderKey, recipientWrap}`.
- The blob and the report route need the recipient's session (identity keys compared in constant time); the owner
  keeps owner access through `/v1/blobs/:sha256` only. Revoking or expiring the link ends the recipient's access, and
  a recipient who isn't invited can then no longer sign in.
- `makeLink`, `openBoundLink`, `wrapForRecipient` and `unwrapFromSender` in `bdrivex-site/js/bdx-client.js` do this.

## Automatic wallet backup

`POST /v1/wallet-backup` keeps sealed copies of what a bWalletX holds besides money: the address book, notes, settings.
The wallet seals each copy on the device; this server only has ciphertext. Requests, exact signed text and answers are
at the top of `src/wallet-backup.js`. It is off (503) unless `WALLET_BACKUP_ENABLED=1`.

- **Where**: `DATA_DIR/wallet-backup.db`, its own SQLite file. It is not in anyone's file list or quota, and the file
  delete, orphan and mirror code can't reach it. So it needs its **own** off-site copy: `node scripts/wallet-backup-snapshot.mjs
  <DATA_DIR>/wallet-backup.db <new file>` writes a consistent one while the server runs. Never copy the live file by hand.
- **Kept**: the newest always; a copy that was followed by one about half its size or less, for 90 days (at most 10, the
  largest first); the last of each day for 30 days and of each month for 12; everything from the last 24 hours, at most
  48. At most 96 MB a wallet, starting at 12 MB and growing by 12 MB a week.
- **Deleting** raises the number, so every other device meets a conflict, reads `deleted: true` and must stop until the
  person turns the backup on again. Off-site snapshots keep deleted copies until they expire.
- **Limits**: 4 MB a copy, 120 signed requests a wallet per 11 minutes; from one address 512 MB an hour and 2 GB a day
  (`WALLET_BACKUP_BYTES_PER_IP_HOUR`, `_DAY`), 64 MB of unfinished requests at once.
- **Full**: `WALLET_BACKUP_MAX_BYTES` (8 GB; the last quarter only for wallets here for a week or more) and
  `WALLET_BACKUP_MIN_FREE_BYTES` (4 GB of disk left alone). Past them a wallet still saves inside what it has, or 256 KB;
  its older copies make way. From 60% the log says `wallet backup: N% full` once an hour. A 64 KB backup with its whole
  history is about 8 MB, so 8 GB is roughly 1,000 active wallets.
- **nginx, before switching it on**: this address must collect the whole request first, so slow or stalled ones never
  reach the server (the rest of the site streams uploads, so it stays off there):
  `location = /v1/wallet-backup { proxy_request_buffering on; client_max_body_size 5m; client_body_timeout 15s; … }`
  with the same proxy headers as `location /`.
- `WALLET_BACKUP_ORIGIN` is the address wallets sign for (default `https://files.bdrivex.com` in production).

## Licence

Open BSV License version 4. See `LICENSE`.
