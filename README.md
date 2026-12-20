# Outlooka Temp Mail

Private Arabic temp-mail inbox for `outlooka.shop`, built as one Cloudflare Worker + D1 database.

## Features
- Password-protected inbox page
- Random and custom address generation at `@outlooka.shop`
- Catch-all receiving through Cloudflare Email Routing
- All-messages view showing which address received each message
- Open any old address and see its messages
- Keeps only the latest 10 messages per address; older ones are deleted automatically on insert
- Verification-code highlighting and copy button
- Optional forwarding copy to Gmail (`FORWARD_TO`)

## Deploy
1. `npm install`
2. `npx wrangler login`
3. `npm run db:create`, then put the returned database ID in `wrangler.toml`
4. `npm run db:schema`
5. Set secrets:
   - `npx wrangler secret put ADMIN_PASSWORD`
   - `npx wrangler secret put SESSION_SECRET`
6. `npm run deploy`
7. In Cloudflare Dashboard for `outlooka.shop`: Email → Email Routing → enable it (this replaces the Hostinger MX records with Cloudflare MX), verify the Gmail destination if forwarding, then Routing rules → Catch-all → Send to a Worker → `outlooka-temp-mail`.
8. Optionally attach a custom hostname such as `mail.outlooka.shop` to the Worker.
