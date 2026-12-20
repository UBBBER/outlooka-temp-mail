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

## Deploy
1. `npm install`
2. `npx wrangler login`
3. `npm run db:create`, then put the returned database ID in `wrangler.toml`
   (skip if the D1 database already exists)
4. `npm run db:schema` (optional for existing DBs — the worker auto-migrates)
5. Set secrets:
   - `npx wrangler secret put ADMIN_PASSWORD`
   - `npx wrangler secret put SESSION_SECRET`
6. `npm run deploy`
7. In Cloudflare Dashboard for `outlooka.shop`: Email → Email Routing → enable it (this replaces the Hostinger MX records with Cloudflare MX), verify the Gmail destination if forwarding, then Routing rules → Catch-all → Send to a Worker → `outlooka-temp-mail`.
8. Optionally attach a custom hostname such as `mail.outlooka.shop` to the Worker.

## Tests
`node test/v2.test.mjs` — local harness with an in-memory SQLite-backed D1
fake; exercises admin bootstrap, user creation/login, address generation,
privacy scoping, admin grouping, and wrong-password rejection. Not deployed.
