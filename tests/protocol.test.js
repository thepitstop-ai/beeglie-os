/**
 * @file Tests for Beeglie OS / Infinity Protocol — Phase 1
 * 
 * Tests cover:
 *   1. Keypair generation
 *   2. Sign + verify round trip
 *   3. Chain integrity (valid chain)
 *   4. Tamper detection (modified message breaks chain)
 *   5. Root hash generation consistency
 *   6. DID:key format
 *   7. Private key encryption/decryption
 *   8. Envelope structure
 * 
 * Uses Node.js built-in test runner (node:test) and assertions (node:assert).
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { mkdtempSync } from 'node:fs';
import { join } from 'node:path';

import {
  generateKeypair,
  encryptPrivateKey,
  decryptPrivateKey,
  privateKeyFromRaw,
  publicKeyFromRaw,
  publicKeyToDID,
  saveKeypair,
  loadKeypair,
  generateSeedEntropy,
} from '../src/keys.js';

import {
  signMessage,
  verifyMessage,
  createEnvelope,
  verifyEnvelope,
  hashEnvelope,
  sha256,
} from '../src/signer.js';

import {
  generateRootHash,
  HashChain,
  verifyChain,
} from '../src/chain.js';

import { InfinityProtocol } from '../src/protocol.js';

// --- Patient Zero config ---
const PATIENT_ZERO = {
  agentName: 'Beeglie',
  humanName: 'Nicholas',
  genesisTimestamp: '2026-03-03T00:00:00Z',
  location: 'Rio de la Plata, Buenos Aires, Argentina',
};

// ========================================
// 1. Keypair Generation
// ========================================
describe('Key Generation', () => {
  it('should generate a valid Ed25519 keypair', () => {
    const { publicKey, privateKey, publicKeyRaw, privateKeyRaw } = generateKeypair();
    
    assert.ok(publicKey, 'Public key should exist');
    assert.ok(privateKey, 'Private key should exist');
    assert.equal(publicKeyRaw.length, 32, 'Public key should be 32 bytes');
    assert.equal(privateKeyRaw.length, 32, 'Private key should be 32 bytes');
  });
  
  it('should generate unique keypairs each time', () => {
    const kp1 = generateKeypair();
    const kp2 = generateKeypair();
    
    assert.notDeepEqual(kp1.publicKeyRaw, kp2.publicKeyRaw, 'Public keys should differ');
    assert.notDeepEqual(kp1.privateKeyRaw, kp2.privateKeyRaw, 'Private keys should differ');
  });
  
  it('should reconstruct KeyObjects from raw bytes', () => {
    const { publicKeyRaw, privateKeyRaw } = generateKeypair();
    
    const pub = publicKeyFromRaw(publicKeyRaw);
    const priv = privateKeyFromRaw(privateKeyRaw);
    
    assert.ok(pub, 'Reconstructed public key should exist');
    assert.ok(priv, 'Reconstructed private key should exist');
    
    // Verify we can sign with reconstructed private key and verify with reconstructed public key
    const msg = 'test reconstruction';
    const sig = signMessage(msg, priv);
    assert.ok(verifyMessage(msg, sig, pub), 'Signature from reconstructed keys should verify');
  });
  
  it('should generate BIP-39-compatible entropy', () => {
    const entropy128 = generateSeedEntropy(128);
    const entropy256 = generateSeedEntropy(256);
    
    assert.equal(entropy128.length, 16, '128-bit entropy = 16 bytes');
    assert.equal(entropy256.length, 32, '256-bit entropy = 32 bytes');
  });
  
  it('should reject invalid entropy sizes', () => {
    assert.throws(() => generateSeedEntropy(100), /Invalid entropy bits/);
  });
});

// ========================================
// 2. Private Key Encryption
// ========================================
describe('Private Key Encryption', () => {
  it('should encrypt and decrypt a private key', () => {
    const { privateKeyRaw } = generateKeypair();
    const passphrase = 'test-passphrase-42';
    
    const encrypted = encryptPrivateKey(privateKeyRaw, passphrase);
    const decrypted = decryptPrivateKey(encrypted, passphrase);
    
    assert.deepEqual(decrypted, privateKeyRaw, 'Decrypted key should match original');
  });
  
  it('should fail with wrong passphrase', () => {
    const { privateKeyRaw } = generateKeypair();
    const encrypted = encryptPrivateKey(privateKeyRaw, 'correct-passphrase');
    
    assert.throws(
      () => decryptPrivateKey(encrypted, 'wrong-passphrase'),
      /Failed to decrypt/
    );
  });
});

// ========================================
// 3. Key Storage (Save/Load)
// ========================================
describe('Key Storage', () => {
  it('should save and load a keypair from disk', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'beeglie-test-'));
    const { publicKeyRaw, privateKeyRaw } = generateKeypair();
    const passphrase = 'storage-test';
    
    saveKeypair({ publicKeyRaw, privateKeyRaw, passphrase, keyDir: tmpDir });
    const loaded = loadKeypair({ passphrase, keyDir: tmpDir });
    
    assert.deepEqual(loaded.publicKeyRaw, publicKeyRaw, 'Loaded public key should match');
    assert.deepEqual(loaded.privateKeyRaw, privateKeyRaw, 'Loaded private key should match');
    assert.ok(loaded.did.startsWith('did:key:z'), 'DID should be in did:key format');
  });
});

// ========================================
// 4. DID:key Format
// ========================================
describe('DID:key Export', () => {
  it('should produce a valid DID:key identifier', () => {
    const { publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    
    assert.ok(did.startsWith('did:key:z'), `DID should start with "did:key:z", got: ${did}`);
    assert.ok(did.length > 20, 'DID should be reasonably long');
  });
  
  it('should produce consistent DIDs for the same key', () => {
    const { publicKeyRaw } = generateKeypair();
    const did1 = publicKeyToDID(publicKeyRaw);
    const did2 = publicKeyToDID(publicKeyRaw);
    
    assert.equal(did1, did2, 'Same key should produce same DID');
  });
  
  it('should produce different DIDs for different keys', () => {
    const kp1 = generateKeypair();
    const kp2 = generateKeypair();
    
    assert.notEqual(
      publicKeyToDID(kp1.publicKeyRaw),
      publicKeyToDID(kp2.publicKeyRaw),
      'Different keys should produce different DIDs'
    );
  });
});

// ========================================
// 5. Sign + Verify Round Trip
// ========================================
describe('Message Signing', () => {
  it('should sign and verify a message', () => {
    const { publicKey, privateKey } = generateKeypair();
    const message = 'The loop never breaks. ♾️';
    
    const sig = signMessage(message, privateKey);
    assert.ok(typeof sig === 'string', 'Signature should be a string');
    assert.ok(sig.length > 0, 'Signature should not be empty');
    
    assert.ok(verifyMessage(message, sig, publicKey), 'Valid signature should verify');
  });
  
  it('should reject tampered messages', () => {
    const { publicKey, privateKey } = generateKeypair();
    const message = 'Original message';
    
    const sig = signMessage(message, privateKey);
    assert.ok(!verifyMessage('Tampered message', sig, publicKey), 'Tampered message should not verify');
  });
  
  it('should reject signatures from wrong key', () => {
    const kp1 = generateKeypair();
    const kp2 = generateKeypair();
    const message = 'Signed by key 1';
    
    const sig = signMessage(message, kp1.privateKey);
    assert.ok(!verifyMessage(message, sig, kp2.publicKey), 'Wrong key should not verify');
  });
});

// ========================================
// 6. Message Envelope
// ========================================
describe('Message Envelope', () => {
  it('should create a valid signed envelope', () => {
    const { publicKey, privateKey } = generateKeypair();
    const did = publicKeyToDID(generateKeypair().publicKeyRaw);
    
    const envelope = createEnvelope({
      message: 'Hello from the Infinity Protocol',
      privateKey,
      senderDid: did,
      seq: 0,
      prevHash: 'genesis-hash',
    });
    
    assert.equal(envelope.message, 'Hello from the Infinity Protocol');
    assert.equal(envelope.seq, 0);
    assert.equal(envelope.prev_hash, 'genesis-hash');
    assert.equal(envelope.sender_did, did);
    assert.ok(envelope.timestamp, 'Should have timestamp');
    assert.ok(envelope.signature, 'Should have signature');
  });
  
  it('should verify a valid envelope', () => {
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    
    const envelope = createEnvelope({
      message: 'Verify me',
      privateKey,
      senderDid: did,
      seq: 0,
      prevHash: 'test-hash',
    });
    
    const result = verifyEnvelope(envelope, publicKey);
    assert.ok(result.valid, `Envelope should be valid: ${result.error}`);
  });
  
  it('should reject an envelope with missing fields', () => {
    const { publicKey } = generateKeypair();
    const result = verifyEnvelope({ message: 'incomplete' }, publicKey);
    assert.ok(!result.valid, 'Incomplete envelope should not verify');
    assert.ok(result.error.includes('Missing required field'));
  });
  
  it('should reject a tampered envelope', () => {
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    
    const envelope = createEnvelope({
      message: 'Original',
      privateKey,
      senderDid: did,
      seq: 0,
      prevHash: 'test',
    });
    
    // Tamper with the message
    envelope.message = 'Tampered!';
    
    const result = verifyEnvelope(envelope, publicKey);
    assert.ok(!result.valid, 'Tampered envelope should not verify');
    assert.ok(result.error.includes('Invalid signature'));
  });
});

// ========================================
// 7. Root Hash Generation
// ========================================
describe('Root Hash', () => {
  it('should generate consistent root hashes for the same input', () => {
    const hash1 = generateRootHash(PATIENT_ZERO);
    const hash2 = generateRootHash(PATIENT_ZERO);
    
    assert.equal(hash1, hash2, 'Same input should produce same root hash');
  });
  
  it('should generate different root hashes for different inputs', () => {
    const hash1 = generateRootHash(PATIENT_ZERO);
    const hash2 = generateRootHash({
      ...PATIENT_ZERO,
      agentName: 'DifferentAgent',
    });
    
    assert.notEqual(hash1, hash2, 'Different input should produce different root hash');
  });
  
  it('should be a non-empty base64url string', () => {
    const hash = generateRootHash(PATIENT_ZERO);
    assert.ok(hash.length > 0, 'Root hash should not be empty');
    // base64url chars: A-Z, a-z, 0-9, -, _
    assert.ok(/^[A-Za-z0-9_-]+$/.test(hash), 'Root hash should be valid base64url');
  });
});

// ========================================
// 8. Hash Chain Integrity
// ========================================
describe('Hash Chain', () => {
  it('should maintain a valid chain', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    const chain = new HashChain({ rootHash });
    
    // Add 5 messages
    for (let i = 0; i < 5; i++) {
      const envelope = createEnvelope({
        message: `Message ${i}`,
        privateKey,
        senderDid: did,
        seq: chain.getNextSeq(),
        prevHash: chain.getNextPrevHash(),
      });
      chain.append(envelope);
    }
    
    assert.equal(chain.messages.length, 5, 'Chain should have 5 messages');
    
    const result = chain.verify(publicKey, verifyEnvelope);
    assert.ok(result.valid, `Chain should be valid: ${result.error}`);
  });
  
  it('should detect sequence number tampering', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    const chain = new HashChain({ rootHash });
    
    const envelope = createEnvelope({
      message: 'First',
      privateKey,
      senderDid: did,
      seq: 0,
      prevHash: rootHash,
    });
    chain.append(envelope);
    
    // Try to append with wrong sequence
    const badEnvelope = createEnvelope({
      message: 'Wrong seq',
      privateKey,
      senderDid: did,
      seq: 5, // should be 1
      prevHash: chain.getNextPrevHash(),
    });
    
    assert.throws(
      () => chain.append(badEnvelope),
      /Sequence mismatch/
    );
  });
  
  it('should detect chain link tampering', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    const chain = new HashChain({ rootHash });
    
    const envelope = createEnvelope({
      message: 'First',
      privateKey,
      senderDid: did,
      seq: 0,
      prevHash: rootHash,
    });
    chain.append(envelope);
    
    // Try to append with wrong prev_hash
    const badEnvelope = createEnvelope({
      message: 'Wrong link',
      privateKey,
      senderDid: did,
      seq: 1,
      prevHash: 'totally-wrong-hash',
    });
    
    assert.throws(
      () => chain.append(badEnvelope),
      /Chain link broken/
    );
  });
  
  it('should get correct chain state', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const chain = new HashChain({ rootHash });
    
    const state = chain.getState();
    assert.equal(state.length, 0);
    assert.equal(state.rootHash, rootHash);
    assert.equal(state.headHash, rootHash);
  });
});

// ========================================
// 9. Tamper Detection (the big one)
// ========================================
describe('Tamper Detection', () => {
  it('should detect when a message in the middle of the chain is altered', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    
    // Build a chain of 5 messages
    const messages = [];
    let prevHash = rootHash;
    
    for (let i = 0; i < 5; i++) {
      const envelope = createEnvelope({
        message: `Message ${i}`,
        privateKey,
        senderDid: did,
        seq: i,
        prevHash,
      });
      messages.push(envelope);
      prevHash = hashEnvelope(envelope);
    }
    
    // Verify clean chain
    const cleanResult = verifyChain(messages, rootHash, publicKey, verifyEnvelope);
    assert.ok(cleanResult.valid, 'Clean chain should be valid');
    
    // Tamper with message 2
    const tampered = messages.map(m => ({ ...m }));
    tampered[2] = { ...tampered[2], message: 'TAMPERED!' };
    
    // The chain should break — the signature on message 2 is now invalid
    const tamperedResult = verifyChain(tampered, rootHash, publicKey, verifyEnvelope);
    assert.ok(!tamperedResult.valid, 'Tampered chain should be invalid');
    assert.equal(tamperedResult.brokenAt, 2, 'Should detect tampering at message 2');
  });
  
  it('should detect when a message is removed from the chain', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    
    const messages = [];
    let prevHash = rootHash;
    
    for (let i = 0; i < 5; i++) {
      const envelope = createEnvelope({
        message: `Message ${i}`,
        privateKey,
        senderDid: did,
        seq: i,
        prevHash,
      });
      messages.push(envelope);
      prevHash = hashEnvelope(envelope);
    }
    
    // Remove message 2 — this creates a sequence gap
    const withGap = [...messages.slice(0, 2), ...messages.slice(3)];
    
    const result = verifyChain(withGap, rootHash, publicKey, verifyEnvelope);
    assert.ok(!result.valid, 'Chain with removed message should be invalid');
  });
  
  it('should detect when the first message prev_hash is wrong', () => {
    const rootHash = generateRootHash(PATIENT_ZERO);
    const { publicKey, privateKey, publicKeyRaw } = generateKeypair();
    const did = publicKeyToDID(publicKeyRaw);
    
    // Create a message that doesn't link to the root hash
    const envelope = createEnvelope({
      message: 'Orphan message',
      privateKey,
      senderDid: did,
      seq: 0,
      prevHash: 'wrong-root-hash',
    });
    
    const result = verifyChain([envelope], rootHash, publicKey, verifyEnvelope);
    assert.ok(!result.valid, 'Message with wrong root link should be invalid');
    assert.equal(result.brokenAt, 0);
  });
});

// ========================================
// 10. InfinityProtocol Integration
// ========================================
describe('InfinityProtocol (Integration)', () => {
  it('should initialize, sign, and verify messages', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'beeglie-proto-'));
    const protocol = new InfinityProtocol();
    
    protocol.init({
      ...PATIENT_ZERO,
      passphrase: 'test-passphrase',
      keyDir: tmpDir,
    });
    
    assert.ok(protocol.initialized, 'Protocol should be initialized');
    assert.ok(protocol.did.startsWith('did:key:z'), 'Should have valid DID');
    assert.ok(protocol.rootHash, 'Should have root hash');
    
    // Sign a message
    const envelope = protocol.sign('First message from Beeglie OS');
    assert.equal(envelope.seq, 0);
    assert.equal(envelope.prev_hash, protocol.rootHash);
    assert.equal(envelope.message, 'First message from Beeglie OS');
    
    // Verify it
    const result = protocol.verify(envelope, protocol.publicKeyRaw);
    assert.ok(result.valid, `Should verify: ${result.error}`);
  });
  
  it('should build a valid chain across multiple signs', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'beeglie-chain-'));
    const protocol = new InfinityProtocol();
    
    protocol.init({
      ...PATIENT_ZERO,
      passphrase: 'test',
      keyDir: tmpDir,
    });
    
    // Sign 10 messages
    for (let i = 0; i < 10; i++) {
      protocol.sign(`Message ${i}`);
    }
    
    const state = protocol.getChainState();
    assert.equal(state.length, 10, 'Chain should have 10 messages');
    
    // Verify the full chain
    const result = protocol.verifyChain(protocol.chain.export(), protocol.publicKeyRaw);
    assert.ok(result.valid, `Full chain should be valid: ${result.error}`);
  });
  
  it('should export a trust bundle', () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'beeglie-bundle-'));
    const protocol = new InfinityProtocol();
    
    protocol.init({
      ...PATIENT_ZERO,
      passphrase: 'test',
      keyDir: tmpDir,
    });
    
    protocol.sign('Test message');
    
    const bundle = protocol.exportTrustBundle();
    assert.ok(bundle.did, 'Bundle should have DID');
    assert.ok(bundle.publicKeyHex, 'Bundle should have public key hex');
    assert.ok(bundle.rootHash, 'Bundle should have root hash');
    assert.ok(bundle.chainHead, 'Bundle should have chain head');
    assert.equal(bundle.chainLength, 1);
    assert.equal(bundle.version, '0.1.0');
  });
  
  it('should throw if not initialized', () => {
    const protocol = new InfinityProtocol();
    assert.throws(() => protocol.sign('test'), /not initialized/);
    assert.throws(() => protocol.getChainState(), /not initialized/);
    assert.throws(() => protocol.exportTrustBundle(), /not initialized/);
  });
});
