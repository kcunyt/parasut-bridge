
import express from 'express';
import crypto from 'crypto';

const app = express();

const CLIENT_ID = process.env.PARASUT_CLIENT_ID;
const CLIENT_SECRET = process.env.PARASUT_CLIENT_SECRET;
const COMPANY_ID = process.env.PARASUT_COMPANY_ID;
const REDIRECT_URI = process.env.PARASUT_REDIRECT_URI;
const WEBHOOK_SECRET = process.env.PARASUT_WEBHOOK_SECRET;

const AUTH_URL =
  'https://id.parasut.com/realms/parasut/protocol/openid-connect/auth';

const TOKEN_URL =
  'https://id.parasut.com/realms/parasut/protocol/openid-connect/token';

const WEBHOOK_URI =
  'https://parasut-bridge.onrender.com/webhooks/parasut';

let tokenSet = null;
let verifier = null;
let oauthState = null;

// Webhook olaylarını geçici bellekte tutar.
// Render yeniden başlarsa bu liste sıfırlanır.
const inboundInvoices = [];

app.get('/', (req, res) => {
  res.json({
    status: 'running',
    configured: !!(
      CLIENT_ID &&
      CLIENT_SECRET &&
      COMPANY_ID &&
      REDIRECT_URI
    ),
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

    tokenSet = {
      ...data,
      expires_at: Date.now() + (data.expires_in || 300) * 1000
    };

    res.send('Paraşüt OAuth bağlantısı başarılı. Token bellekte saklandı.');
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

async function getAccessToken() {
  if (!tokenSet) {
    throw new Error('Önce /oauth/start adresinden OAuth bağlantısı kurun.');
  }

  if (Date.now() < tokenSet.expires_at - 60000) {
    return tokenSet.access_token;
  }

  if (!tokenSet.refresh_token) {
    tokenSet = null;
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

  tokenSet = {
    ...data,
    expires_at: Date.now() + (data.expires_in || 300) * 1000
  };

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
      `https://api.parasut.com/v4/${COMPANY_ID}/purchase_bills?include=active_e_document`,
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

// Paraşüt webhook: gelen e-Fatura olaylarını alır.
app.post('/webhooks/parasut', express.json({ limit: '5mb' }), (req, res) => {
  const received = Buffer.from(req.get('X-Client-Key') || '');
  const expected = Buffer.from(WEBHOOK_SECRET || '');

  if (
    expected.length !== 64 ||
    received.length !== expected.length ||
    !crypto.timingSafeEqual(received, expected)
  ) {
    return res.sendStatus(401);
  }

  const event = req.body || {};

  if (
    event.resource === 'inbound_e_invoice' &&
    event.action === 'create'
  ) {
    inboundInvoices.unshift({
      event_id: event.event_id,
      event_date: event.event_date,
      invoice: event.data
    });

    if (inboundInvoices.length > 100) {
      inboundInvoices.pop();
    }
  }

  console.log('Paraşüt webhook alındı:', {
    event_id: event.event_id,
    resource: event.resource,
    action: event.action
  });

  return res.sendStatus(200);
});

// Webhook ile alınan gelen e-Faturaları görüntüleme.
app.get('/api/inbound-e-invoices', (req, res) => {
  res.json({
    count: inboundInvoices.length,
    invoices: inboundInvoices
  });
});

// Webhook aboneliğini Paraşüt'te oluşturur.
// Bu işlem API üzerinde kayıt oluşturduğu için setup anahtarı ister.
app.post('/api/webhooks/inbound-e-invoice/register', async (req, res) => {
  try {
    const setupKey = (req.get('X-Webhook-Setup-Key') || '').trim();
const savedSecret = (WEBHOOK_SECRET || '').trim();

if (!savedSecret || setupKey !== savedSecret) {
  console.log('Webhook key mismatch. Header length:', setupKey.length, 'Env length:', savedSecret.length);
  return res.sendStatus(401);
}

   if (!/^[A-Fa-f0-9]{64}$/.test(WEBHOOK_SECRET.trim())) {
      return res.status(400).json({
        error: 'PARASUT_WEBHOOK_SECRET 64 harf/rakam olmalı.'
      });
    }

    const token = await getAccessToken();

    const response = await fetch(
      `https://api.parasut.com/v4/${COMPANY_ID}/webhooks`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
          'Content-Type': 'application/vnd.api+json'
        },
        body: JSON.stringify({
          data: {
            type: 'webhook',
            attributes: {
              model: 'inbound_e_invoice',
              action: 'create',
              uri: WEBHOOK_URI,
              client_key: WEBHOOK_SECRET
            }
          }
        })
      }
    );

    const data = await response.json().catch(() => ({}));
    console.log('PARASUT WEBHOOK REGISTER STATUS:', response.status);
console.log('PARASUT WEBHOOK REGISTER RESPONSE:', JSON.stringify(data));
    return res.status(response.status).json(data);
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Paraşüt bridge running on port ${PORT}`);
});
app.get('/api/e-invoice-inboxes', async (req, res) => {
  try {
    const token = await getAccessToken();

    const response = await fetch(
      `https://api.parasut.com/v4/${COMPANY_ID}/e_invoice_inboxes`,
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
