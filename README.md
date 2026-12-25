# Outlooka Temp Mail

Private Arabic temp-mail inbox for `outlooka.shop`, built as one Cloudflare Worker + D1 database.

## v2 features
- **Multi-user accounts**: username + password login, roles `admin` / `user`.
  Only the admin creates accounts (no public signup). Passwords are hashed with
  PBKDF2 (per-user salt, 120k iterations); sessions are HMAC-signed cookies
  (30 days). Login locks for 15 minutes after 5 failed attempts.
- **Admin bootstrap**: on first run, if the `users` table is empty, an `admin`
  account is created with the password from the `ADMIN_PASSWORD` secret
  (stored hashed). The admin can change it later in Settings. Log in as
  username `admin` with that password.
- **Privacy**: each user sees only their own addresses/messages. The admin sees
  everything grouped/classified by owner, including an "unassigned" group for
  legacy data and mail to unknown addresses.
- **Address generation**: American first name + 4-digit number
  (e.g. `james4821@outlooka.shop`), uniqueness-checked. Custom names still
  allowed. Per-user address quota (default 50, admin sets it; admin unlimited).
- **Professional Arabic RTL dashboard**: stats, inbox with search + filters
  (admin can filter by user), my addresses, user management (add / disable /
  reset password / quota / delete — deleting a user keeps their mail as
  unassigned), and settings (change password; admin toggles the Gmail
  forward copy, stored in D1). Inbox auto-refreshes every 10 seconds.
- **Web Push notifications**: per-user, per-device subscriptions; a new
  message notifies only the address owner, even with the site closed.
  Notification shows sender + recipient; the verification code is included
  only if the user opts in (off by default, lock-screen privacy). Tapping
  opens that message. Dead subscriptions (404/410) are cleaned up.
  iPhone: add to Home Screen first, open from the icon, enable in Settings.
- **PWA**: installable on iPhone (Safari → Share → Add to Home Screen) and
  Android (install prompt/button). Serves `/manifest.webmanifest`, icons and
  `/sw.js` (app-shell cache, API always network).
- Catch-all receiving through Cloudflare Email Routing; mail is stored under
  the address owner's account.
- Keeps only the latest 10 messages per address; older ones are deleted
  automatically on insert.
- Verification-code highlighting and copy button.
- Optional forwarding copy to Gmail (`FORWARD_TO`), toggleable in Settings.
- **Auto-migration**: the worker creates `users`/`settings` and adds
  `owner_id` columns to existing `addresses`/`messages` on startup, so v1
  data keeps working (as unassigned, visible to admin).

- **Numbers (أرقام)**: browse receive-sms.cc countries/numbers, generate
  numbers by varying the last 3 digits of a base number (invalid ones are
  auto-blocked), save/label/mark used/block per user, view SMS with big
  copyable codes (4/6/8 digits), Arabic translation, new-message sound +
  toast. Server-side fetching is cached (countries 6h, browse 10m,
  messages 30s, validity checks 24h) and capped to limit site load.
  Since 2026-12-23 receive-sms.cc gates message bodies behind a free
  account: set env secrets `SMS_ACCOUNT_EMAIL` / `SMS_ACCOUNT_PASSWORD`
  (or POST them as admin to `/api/numbers/account`, stored in D1
  `worker_secrets`) and the worker logs in automatically, caching the
  session cookie in `worker_secrets` and re-logging in when gated again.
  If login is unavailable it falls back to the same public pool on
  asms.ai so codes stay readable.

## Deploy
1. `npm install`
2. `npx wrangler login`
3. `npm run db:create`, then put the returned database ID in `wrangler.toml`
   (skip if the D1 database already exists)
4. `npm run db:schema` (optional for existing DBs — the worker auto-migrates)
5. Set secrets:
   - `npx wrangler secret put ADMIN_PASSWORD`
   - `npx wrangler secret put SESSION_SECRET`
   - Web Push (notifications): **no VAPID secrets needed.** On first use
     (first `/api/push/config` or first notification) the worker generates
     its own VAPID key pair and stores it in the `worker_secrets` D1 table
     (created automatically, never exposed through any API; only the public
     key is returned to browsers). This is the normal path for browser-based
     deploys (GitHub + Workers Builds), where the private key would
     otherwise have to be pasted into a dashboard.
     Optional override: set `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` /
     `VAPID_SUBJECT` secrets (generate with `node scripts/gen-vapid.mjs`);
     env secrets take priority over the stored pair. Never commit the
     private key. Changing the effective keys later (setting/removing env
     secrets, or deleting the `vapid_keys` row) invalidates all existing
     subscriptions — users just re-enable notifications.
6. `npm run deploy`
7. In Cloudflare Dashboard for `outlooka.shop`: Email → Email Routing → enable it (this replaces the Hostinger MX records with Cloudflare MX), verify the Gmail destination if forwarding, then Routing rules → Catch-all → Send to a Worker → `outlooka-temp-mail`.
8. Attach the custom hostname `mail.outlooka.shop` to the Worker.
   `workers_dev = false` in wrangler.toml keeps the workers.dev subdomain
   closed so the site is reachable only on the custom domain.

## Tests
`node test/v2.test.mjs` — local harness with an in-memory SQLite-backed D1
fake; exercises admin bootstrap, user creation/login, address generation,
privacy scoping, admin grouping, and wrong-password rejection. Not deployed.

## Health & maintenance (2026-12-25)
- `GET /api/health` — public liveness + D1 check (no secrets/data).
- `GET /api/numbers/health` — admin only; probes the 5 external numbers
  sources in parallel (8s timeout), cached 5 min in D1; `?force=1` re-probes.
- Daily Cron Trigger (03:17 UTC) runs cleanup: stale number cache (>7d)
  and latest-10-messages-per-recipient enforcement. Never deletes
  addresses, users, or saved numbers.

## Old source gating (2026-12-25)
- Partial gating (some messages readable, older ones gated) is now
  detected; readable old-source messages are merged with the public
  fallback pool instead of being replaced, on any page, and the API
  reports `gated_count` for what stayed gated.
- Auto-login with the saved account is rate-limited to one attempt per
  10 minutes after a failure, and a new cookie is only stored after it
  is verified to actually ungate messages. Manual session paste in the
  admin card remains the reliable unlock when auto-login is blocked.

## Numbers lifecycle: auto hide / return (2026-12-25)
- Sources and numbers carry persisted health (`source_health`,
  `number_visibility`). Grace: 3 consecutive failures hide a source or
  number from browse/countries; 2 consecutive successes bring it back
  automatically. One network blip never hides anything.
- A Cron Trigger every 15 minutes probes all sources and re-probes up
  to 20 hidden numbers (oldest first), so revived numbers return by
  themselves. Checker verdicts (gone/gated vs readable) and browse
  sightings also update visibility.
- Merged browse dedupes by number, keeps every contributing source in
  `sources`, and ranks by `quality_score` (message freshness, empty
  inbox penalty, corroboration by 2+ sources), not raw count.
