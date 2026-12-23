[README.md](https://github.com/user-attachments/files/36777514/README.md)
# Paraşüt OAuth Bridge — starter only

This is a minimal Node.js prototype for a Paraşüt OAuth callback and a read-only purchase-invoice API route.

## Important limitations
- This is NOT a production-ready ChatGPT MCP server and does not connect to the existing ChatGPT plugin by itself.
- Tokens are held only in process memory and will be lost on restart. Do not use for real accounting until encrypted persistent token storage and access controls are implemented.
- Add HTTPS, per-user authentication, CSRF/session protection, secure token storage, audit logs, rate limits, and careful API response filtering before deployment.
- Confirm the exact Paraşüt API endpoint and accepted/approved e-invoice filtering against current API docs/account response. This starter endpoint only retrieves purchase invoices; it does not create, edit, or delete records.
- Never commit `.env` or share client secrets/tokens in chat.

## Run locally
1. Install Node.js 20+.
2. Copy `.env.example` to `.env` and fill values privately.
3. `npm install`
4. `npm start`
5. For local OAuth, Paraşüt must accept the exact redirect URI you registered. A public HTTPS deployment normally needs the deployed `/oauth/callback` URL.

## OAuth flow
Open `/oauth/start`, sign in and consent at Paraşüt, then return to `/oauth/callback`.
