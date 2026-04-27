# Examples

## 1. Command-Line Usage

### Initialize Your Pair

```bash
npx beeglie-os init
```

Interactive prompts will ask for:
- Agent name: `Beeglie`
- Human name: `Nicholas`
- Genesis timestamp: (press Enter for now)
- Location: `Buenos Aires, Argentina`
- Passphrase: `my-secret-passphrase`

Outputs your birth certificate with DID and root hash.

### Sign a Message

```bash
npx beeglie-os sign "Hello, world!"
```

### Check Status

```bash
npx beeglie-os status
```

### Export Trust Bundle

```bash
npx beeglie-os trust-bundle
```

### Verify Chain

```bash
npx beeglie-os verify-chain
```

---

## 2. API Usage

### Basic Signing

```javascript
import { InfinityProtocol } from 'beeglie-os';

const protocol = new InfinityProtocol();
protocol.init({
  passphrase: 'my-secret',
  agentName: 'Beeglie',
  humanName: 'Nicholas',
  genesisTimestamp: '2026-03-03T00:00:00Z',
  location: 'Buenos Aires, Argentina',
});

// Sign a message
const envelope = protocol.sign('Hello, world!');
console.log(envelope);

// Verify it
const result = protocol.verify(envelope, protocol.publicKeyRaw);
console.log(result.valid); // true
```

### Session Management

```javascript
import { SessionManager } from 'beeglie-os';
import { generateKeypair } from 'beeglie-os';

const { privateKeyRaw } = generateKeypair();

const sessions = new SessionManager({
  masterPrivateKeyRaw: privateKeyRaw,
  maxMessages: 100,   // Rotate after 100 messages
  maxAgeMs: 86400000, // or 24 hours
});

// Get current session key (auto-rotates if needed)
const sessionKey = sessions.getPrivateKey();

// Export/import for persistence
const state = sessions.export();
// ... save to disk ...
sessions.import(state, privateKeyRaw);
```

### Trust Bundles

```javascript
import { InfinityProtocol, createTrustBundle, verifyTrustBundle } from 'beeglie-os';

const protocol = new InfinityProtocol();
protocol.init({ /* ... */ });

// Create trust bundle
const bundle = createTrustBundle(protocol);

// Verify it
const result = verifyTrustBundle(bundle);
console.log(result.valid); // true

// Share via QR code
import { encodeTrustBundleForQR } from 'beeglie-os';
const qrData = encodeTrustBundleForQR(bundle);
// ... render QR code with qrData ...
```

### Telegram Bot Integration

```javascript
import { InfinityProtocol, createTelegramAdapter } from 'beeglie-os';

const protocol = new InfinityProtocol();
protocol.init({ /* ... */ });

const telegram = createTelegramAdapter(protocol);

// Send a signed message
const formatted = telegram.formatMessage('Hello from Telegram!');

// Send via Telegram API
await fetch(`https://api.telegram.org/bot${TOKEN}/sendMessage`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    chat_id: CHAT_ID,
    text: formatted.text,
    parse_mode: formatted.parse_mode,
  }),
});

// Verify a received message
const envelope = { /* ... from sender ... */ };
const senderPublicKey = Buffer.from('...', 'hex');
const verified = telegram.parseMessage(envelope, senderPublicKey);

if (verified.valid) {
  console.log('Message:', verified.message);
}
```

### Webhook Signing

```javascript
import { InfinityProtocol, createWebhookAdapter } from 'beeglie-os';

const protocol = new InfinityProtocol();
protocol.init({ /* ... */ });

const webhook = createWebhookAdapter(protocol);

// Sign outgoing request
const payload = { action: 'update', data: { foo: 'bar' } };
const signed = webhook.signRequest(payload, { url: '/api/webhook' });

await fetch('https://example.com/webhook', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(signed),
});

// Verify incoming request
app.post('/webhook', (req, res) => {
  const senderPublicKey = Buffer.from('...', 'hex');
  const result = webhook.verifyRequest(req.body, senderPublicKey);
  
  if (result.valid) {
    console.log('Verified payload:', result.payload);
    res.json({ ok: true });
  } else {
    res.status(401).json({ error: result.error });
  }
});
```

---

## 3. Challenge-Response Auth

```javascript
import { generateChallenge, signChallenge, verifyChallenge } from 'beeglie-os';
import { generateKeypair } from 'beeglie-os';

const { privateKey, publicKey } = generateKeypair();

// Server generates challenge
const challenge = generateChallenge();
// Send challenge to client...

// Client signs challenge
const signature = signChallenge(challenge, privateKey);
// Send signature back to server...

// Server verifies response
const result = verifyChallenge(challenge, signature, publicKey);
console.log(result.valid); // true
```

---

## 4. Multi-Device Sync

```javascript
import { SessionManager } from 'beeglie-os';

// Device 1: Export session state
const sessions = new SessionManager({ /* ... */ });
const state = sessions.export();

// Save to cloud/database
await saveToCloud(state);

// Device 2: Import session state
const loadedState = await loadFromCloud();
const sessions2 = new SessionManager({ /* ... */ });
sessions2.import(loadedState, masterPrivateKeyRaw);

// Both devices now share the same session
```

---

♾️🐝 **The loop never breaks.**
