const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json({ limit: '1mb' }));

const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/connect' });

// ---------------------------------------------------------------------------
// In-Memory Database
// ---------------------------------------------------------------------------
const users = new Map();
const connectedClients = new Map();

// ---------------------------------------------------------------------------
// Health / status endpoint – required by every cloud host for uptime checks
// ---------------------------------------------------------------------------
app.get('/', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'e2ee-relay',
    users: users.size,
    connections: connectedClients.size,
    uptime: Math.floor(process.uptime()),
  });
});

app.get('/health', (_req, res) => res.sendStatus(200));

// ---------------------------------------------------------------------------
// HTTP Endpoints
// ---------------------------------------------------------------------------

// Register User
app.post('/register', (req, res) => {
  const {
    user_id,
    username,
    identity_public_key,
    identity_dh_public_key,
    signed_prekey_public,
    signed_prekey_signature,
  } = req.body;

  if (!user_id || !username || !identity_public_key || !signed_prekey_public || !signed_prekey_signature) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  for (const [id, user] of users.entries()) {
    if (user.username === username && id !== user_id) {
       return res.status(409).json({ error: 'Username already taken' });
    }
  }

  users.set(user_id, {
    username,
    identity_public_key,
    identity_dh_public_key: identity_dh_public_key || null,
    signed_prekey_public,
    signed_prekey_signature
  });

  console.log(`[REG] ${username} (${user_id.substring(0, 12)}…)`);
  res.status(201).json({ success: true });
});

// Search Users
app.get('/search', (req, res) => {
  const { username } = req.query;
  if (!username) {
    return res.status(400).json({ error: 'Username query parameter is required' });
  }
  const results = [];
  for (const [user_id, user] of users.entries()) {
    if (user.username.toLowerCase().includes(username.toLowerCase())) {
      results.push({ username: user.username, user_id });
    }
  }
  res.json({ results });
});

// Get User Keys
app.get('/keys/:user_id', (req, res) => {
  const { user_id } = req.params;
  const user = users.get(user_id);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }
  res.json({
    identity_public_key: user.identity_public_key,
    identity_dh_public_key: user.identity_dh_public_key,
    signed_prekey_public: user.signed_prekey_public,
    signed_prekey_signature: user.signed_prekey_signature
  });
});

// ---------------------------------------------------------------------------
// WebSocket Relay
// ---------------------------------------------------------------------------

// Ping every client every 25 s – cloud proxies (Render, Railway, Heroku)
// drop idle sockets after ~30-60 s.  Pong proves the client is alive.
const PING_INTERVAL = 25_000;

wss.on('connection', (ws, req) => {
  let authenticatedUserId = null;
  let alive = true;

  // ── keep-alive ping ─────────────────────────────────────────────────
  const pingTimer = setInterval(() => {
    if (!alive) {
      console.log(`[WS] ${authenticatedUserId?.substring(0, 12) ?? '?'}… ping timeout, closing`);
      clearInterval(pingTimer);
      return ws.terminate();
    }
    alive = false;
    ws.ping();
  }, PING_INTERVAL);

  ws.on('pong', () => { alive = true; });

  // ── message handler ─────────────────────────────────────────────────
  ws.on('message', (message) => {
    try {
      const data = JSON.parse(message);

      if (data.type === 'auth') {
        const { user_id } = data;
        if (!users.has(user_id)) {
          ws.send(JSON.stringify({ type: 'error', message: 'User not registered' }));
          ws.close();
          return;
        }
        authenticatedUserId = user_id;
        connectedClients.set(user_id, ws);
        console.log(`[WS] ${user_id.substring(0, 12)}… authenticated`);
        ws.send(JSON.stringify({ type: 'welcome', message: 'Authenticated successfully' }));
        return;
      }

      if (!authenticatedUserId) {
         ws.send(JSON.stringify({ type: 'error', message: 'Not authenticated' }));
         return;
      }

      if (data.type === 'chat_message') {
         const { recipient_id, ephemeral_key, ratchet_counter, ciphertext, timestamp, expires_at } = data;

         if (!recipient_id || !ciphertext) {
           ws.send(JSON.stringify({ type: 'error', message: 'Invalid message packet' }));
           return;
         }

         const recipientWs = connectedClients.get(recipient_id);
         if (recipientWs && recipientWs.readyState === WebSocket.OPEN) {
            recipientWs.send(JSON.stringify({
              type: 'chat_message',
              sender_id: authenticatedUserId,
              ephemeral_key, ratchet_counter, ciphertext, timestamp, expires_at
            }));
            ws.send(JSON.stringify({ type: 'delivery_ack', message_id: timestamp, status: 'delivered' }));
         } else {
             ws.send(JSON.stringify({ type: 'delivery_ack', message_id: timestamp, status: 'offline' }));
         }
      }
    } catch (err) {
      console.error('[WS] parse error:', err.message);
    }
  });

  ws.on('close', () => {
    clearInterval(pingTimer);
    if (authenticatedUserId) {
       connectedClients.delete(authenticatedUserId);
       console.log(`[WS] ${authenticatedUserId.substring(0, 12)}… disconnected`);
    }
  });

  ws.on('error', () => {
    clearInterval(pingTimer);
  });
});

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------
const PORT = process.env.PORT || 3000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`E2EE Relay Server listening on :${PORT}`);
});
