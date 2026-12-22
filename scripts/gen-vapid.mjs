// Generates a VAPID key pair for Web Push. Run ONCE at deploy time:
//   node scripts/gen-vapid.mjs
// Then store BOTH values as Cloudflare secrets (never commit them):
//   npx wrangler secret put VAPID_PUBLIC_KEY
//   npx wrangler secret put VAPID_PRIVATE_KEY
//   npx wrangler secret put VAPID_SUBJECT   (e.g. mailto:admin@outlooka.shop)
// Rotating keys later invalidates every existing subscription.
import { generateKeyPairSync } from "node:crypto";

const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pubJwk = publicKey.export({ format: "jwk" });
const privJwk = privateKey.export({ format: "jwk" });
const uncompressed = Buffer.concat([
  Buffer.from([4]),
  Buffer.from(pubJwk.x, "base64url"),
  Buffer.from(pubJwk.y, "base64url"),
]);
console.log("VAPID_PUBLIC_KEY =", uncompressed.toString("base64url"));
console.log("VAPID_PRIVATE_KEY =", privJwk.d);
console.log("\nStore both with `wrangler secret put`. Do not commit them anywhere.");
