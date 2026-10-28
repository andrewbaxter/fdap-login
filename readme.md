![Screenshot](./screenshot.avif)

This is a very minimal OIDC provider for use with [FDAP](https://github.com/andrewbaxter/openfdap).

It retrieves user data from FDAP to validate the login, and sends a response containing only an `id_token` and only the FDAP user id as the `sub` in the `id_token`. This should be sufficient for other applications working with FDAP to retrieve information from the FDAP server independently.

The login form is unstyled - you should prepare a directory with CSS (`style.css`) and other assets (optionally also `script.js`) if you want styling. There's a [reference style](https://github.com/andrewbaxter/fdap-oidc-style) shown in the screenshot.

# Installation

`cargo build`

# Use

1. Create a secret (any random string) for fdap-login to use to read user data from fdap. You can generate one with `fdap-login generate-secret`. A placeholder is used below that you should replace: `MYTOKEN`.

1. Prepare a config file (see `source/generated/jsonschema/config.schema.json` for all options):

   ```jsonc
   {
     // Socket address to bind to
     "bind_addr": "0:8001",
     // The URL clients reach this server at, including scheme and any path prefix
     // added by your reverse proxy. Used as the OIDC issuer and in all URLs
     // handed to clients.
     "public_base_url": "https://login.example.org",
     // Base URL of FDAP server
     "fdap_base_url": "http://127.0.0.1:64116",
     // Token for accessing FDAP server
     "fdap_token": "MYTOKEN",
     // Path to dir containing additional assets for login screen: `style.css`,
     // `script.js` (optional)
     "static_dir": "/srv/oidc",
     // Where to store the ID token signing key. Generated if missing. If omitted
     // a new key is generated on every start, invalidating outstanding tokens.
     "jwt_key_path": "/var/lib/fdap-login/jwt.pem",
     // Addresses/CIDR ranges of reverse proxies in front of fdap-login. Login
     // attempts are rate limited per client IP; `Forwarded`/`X-Forwarded-For`
     // headers are only trusted from these addresses. Omit if there's no proxy.
     "trusted_proxies": ["127.0.0.1/32"],
     // Login attempts allowed per client IP per minute (default 5)
     "login_attempts_per_minute": 5,
   }
   ```

   `static_dir` should be the path to your style, e.g. the reference style linked above.

   Run `fdap-login run /path/to/config.json --validate` to check the config.

1. Add the following user to your OpenFDAP config to allow fdap-login to read user data and the client registry.

   ```jsonc
   {
     "users": {
       "MYTOKEN": [
         {
           // What fdap-login can access in the fdap-database
           "path": [
             { "string": "user" },
             "wildcard",
             { "string": "fdap-login" },
           ],
           // What it can do to the data
           "action": {
             "read": true,
             "write": false,
           },
         },
         {
           // Client (relying party) registry
           "path": [
             { "string": "fdap-login" },
             { "string": "clients" },
             "wildcard",
           ],
           "action": {
             "read": true,
             "write": false,
           },
         },
       ],
     },
   }
   ```

1. Add the following to the FDAP database for each user (at `/user/X`)

   ```jsonc
   {
     "fdap-login": {
       // Replace the value with the user's hashed password in PHC format:
       // https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md
       //
       // You can generate this with `fdap-login hash-password`. argon2 and scrypt
       // hashes are accepted.
       "password": "PHC_PASSWORD_HASH",
     },
   }
   ```

   Changing a user's password (or removing the user) invalidates their existing login sessions.

1. Register each relying party in the FDAP database at `/fdap-login/clients/CLIENT_ID`:

   ```jsonc
   {
     "redirect_uris": ["https://app.example.org/oidc/callback"],
     // For confidential clients: the client secret (generate one with
     // `fdap-login generate-secret`). Omit for public clients (browser/native
     // apps), which must then use PKCE with S256.
     "secret": "CLIENT_SECRET",
   }
   ```

1. Run `fdap-login run /path/to/config.json`

1. Point relying parties at the discovery document, `PUBLIC_BASE_URL/.well-known/openid-configuration`. Users can log out at `PUBLIC_BASE_URL/oidc/logout` (also advertised as `end_session_endpoint`).
