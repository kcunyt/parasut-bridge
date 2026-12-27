const express = require('express');
const crypto = require('crypto');

const app = express();

const CLIENT_ID = process.env.PARASUT_CLIENT_ID;
const CLIENT_SECRET = process.env.PARASUT_CLIENT_SECRET;
const COMPANY_ID = process.env.PARASUT_COMPANY_ID;
const REDIRECT_URI = process.env.PARASUT_REDIRECT_URI;

const AUTH_URL =
  'https://id.parasut.com/realms/parasut/protocol/openid-connect/auth';

const TOKEN_URL =
  'https://id.parasut.com/realms/parasut/protocol/openid-connect/token';

let tokenSet = null;
let verifier = null;
let oauthState = null;

app.get('/', (req, res) => {
  res.json({
    status: 'running',
    configured: !!(CLIENT_ID && CLIENT_SECRET && COMPANY_ID && REDIRECT_URI),
    mode: 'read-only'
  });
});

app.get('/oauth/start', (req, res) => {
  verifier = crypto.randomBytes(32).toString('base64url');
  oauthState = crypto.randomBytes(16).toString('hex');

  const challenge = crypto
    .createHash('sha256')
    .update(verifier)
    .digest('base64url');

  const url = new URL(AUTH_URL);

  url.searchParams.set('client_id', CLIENT_ID);
  url.searchParams.set('redirect_uri', REDIRECT_URI);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid');
  url.searchParams.set('state', oauthState);
  url.searchParams.set('code_challenge', challenge);
  url.searchParams.set('code_challenge_method', 'S256');

  res.redirect(url.toString());
});

app.get('/oauth/callback', async (req, res) => {
  try {
    if (req.query.state !== oauthState) {
      return res.status(400).send('OAuth state mismatch');
    }

    const response = await fetch(TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        code: req.query.code,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier
      })
    });

    const data = await response.json();

    if (!response.ok) {
      return res.status(response.status).json(data);
    }

    tokenSet = data;

    res.send('Paraşüt OAuth bağlantısı başarılı. Token bellekte saklandı.');
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

async function getAccessToken() {
  if (!tokenSet) {
    throw new Error('Önce /oauth/start adresinden OAuth bağlantısı kurun.');
  }

  if (tokenSet.expires_at && Date.now() < tokenSet.expires_at) {
    return tokenSet.access_token;
  }

  if (tokenSet.expires_in && tokenSet.created_at) {
    const expiry = tokenSet.created_at + tokenSet.expires_in * 1000;

    if (Date.now() < expiry - 60000) {
      return tokenSet.access_token;
    }
  }

  if (!tokenSet.refresh_token) {
    throw new Error('Token süresi doldu. Yeniden OAuth bağlantısı kurun.');
  }

  const response = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      refresh_token: tokenSet.refresh_token
    })
  });

  const data = await response.json();

  if (!response.ok) {
    tokenSet = null;
    throw new Error('Token yenilenemedi. Yeniden OAuth bağlantısı kurun.');
  }

  tokenSet = data;
  return tokenSet.access_token;
}

app.get('/api/me', async (req, res) => {
  try {
    const token = await getAccessToken();

    const response = await fetch('https://api.parasut.com/v4/me', {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json'
      }
    });

    const data = await response.json();
    res.status(response.status).json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/purchase-bills', async (req, res) => {
  try {
    const token = await getAccessToken();

    const response = await fetch(
      `https://api.parasut.com/v4/${COMPANY_ID}/purchase_bills`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json'
        }
      }
    );

    const data = await response.json();
    res.status(response.status).json(data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Paraşüt bridge running on port ${PORT}`);
});
