// Secrets are provisioned out-of-band (`wrangler secret put`), so they are
// intentionally absent from wrangler.jsonc and from the generated Env type.
// OIDC_SIGNING_KEYS is optional: when unset, OAuth signing uses the legacy D1
// private-JWK path so existing deployments and local development keep working.
interface Env {
  OIDC_SIGNING_KEYS?: string;
}
