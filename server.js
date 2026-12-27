import express from 'express';
import crypto from 'node:crypto';

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const CLIENT_ID = process.env.PARASUT_CLIENT_ID;
const CLIENT_SECRET = process.env.PARASUT_CLIENT_SECRET || '';
const REDIRECT_URI = process.env.PARASUT_REDIRECT_URI;
const COMPANY_ID = process.env.PARASUT_COMPANY_ID;

let tokenSet = null;
let verifier = null;
let oauthState = null;

function requiredEnv() {
  return CLIENT_ID && REDIRECT_URI && COMPANY_ID;
}

function b64url(buf) {
  return buf.toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

app.get('/', (_req, res) => {
  res.json({
    service: 'Parasut read-only bridge',
    status: 'running',
    configured: Boolean(requiredEnv()),
    mode: 'read-only'
  });
});

app.get('/oauth/start', (_req, res) => {
  if (!requiredEnv()) {
    return res.status(500).send('Environment variables missing.');
  }

  verifier = b64url(crypto.randomBytes(48));
  oauthState = b64url(crypto.randomBytes(24));

  const challenge = b64url(
    crypto.createHash('sha256').update(verifier).digest()
  );

  const url = new URL(
    'https://id.parasut.com/realms/parasut/protocol/openid-connect/auth'
  );

  url.search = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid offline_access',
    state: oauthState,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    kc_idp_hint: 'parasut'
  }).toString();

  res.redirect(url.toString());
});

app.get('/oauth/callback', async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    return res.status(400).send('Paraşüt OAuth error.');
  }

  if (!code || !state || state !== oauthState || !verifier) {
    return res.status(400).send('OAuth validation failed. Restart connection.');
  }

  try {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: CLIENT_ID,
      code: String(code),
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier
    });

    if (CLIENT_SECRET) {
      body.set('client_secret', CLIENT_SECRET);
    }

    const r = await fetch(
      'https://id.parasut.com/realms/parasut/protocol/openid-connect/token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded'
        },
        body
      }
    );

    const data = await r.json();

    if (!r.ok) {
      return res.status(r.status).json({
        error: 'token_exchange_failed',
        details: data
      });
    }

    tokenSet = {
      ...data,
      created_at: Date.now()
    };

    verifier = null;
    oauthState = null;

    res.send('Paraşüt bağlantısı başarılı. Demo token bellekte tutuluyor.');
  } catch {
    res.status(500).send('OAuth callback failed.');
  }
});

async function getAccessToken() {
  if (!tokenSet?.access_token) {
    throw new Error('Not connected. Open /oauth/start first.');
  }

  const expiresAt =
    (tokenSet.created_at || Date.now()) +
    (tokenSet.expires_in || 300) * 1000;

  if (Date.now() < expiresAt - 30000) {
    return tokenSet.access_token;
  }

  if (!tokenSet.refresh_token) {
    throw new Error('Reconnect Paraşüt.');
  }

  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: CLIENT_ID,
    refresh_token: tokenSet.refresh_token
  });

  if (CLIENT_SECRET) {
    body.set('client_secret', CLIENT_SECRET);
  }

  const r = await fetch(
    'https://id.parasut.com/realms/parasut/protocol/openid-connect/token',
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body
    }
  );

  const data = await r.json();

  if (!r.ok) {
    throw new Error('Token refresh failed. Reconnect Paraşüt.');
  }

  tokenSet = {
    ...data,
    created_at: Date.now()
  };

  return tokenSet.access_token;
}

app.get('/api/purchase-bills', async (_req, res) => {
  try {
    const token = await getAccessToken();

    const url =
      `https://api.parasut.com/v4/${encodeURIComponent(COMPANY_ID)}/purchase_bills`;

    const r = await fetch(url, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json'
      }
    });

    const data = await r.json();

    if (!r.ok) {
      return res.status(r.status).json({
        error: 'parasut_api_error',
        details: data
      });
    }

    res.json(data);
  } catch (e) {
    res.status(401).json({
      error: String(e.message || 'Not connected')
    });
  }
});

app.listen(PORT, () => {
  console.log(`Paraşüt bridge listening on ${PORT}`);
});
