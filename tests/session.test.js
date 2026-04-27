/**
 * @file Session management tests
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  deriveSessionKey,
  SessionManager,
  generateChallenge,
  signChallenge,
  verifyChallenge,
} from '../src/session.js';
import { generateKeypair } from '../src/keys.js';

describe('Session Management', () => {
  it('should derive deterministic session keys from master key', () => {
    const masterKey = randomBytes(32);
    const sessionId = 'session-001';
    
    const session1 = deriveSessionKey(masterKey, sessionId);
    const session2 = deriveSessionKey(masterKey, sessionId);
    
    // Same inputs → same session key
    assert.equal(session1.privateKeyRaw.toString('hex'), session2.privateKeyRaw.toString('hex'));
    assert.equal(session1.publicKeyRaw.toString('hex'), session2.publicKeyRaw.toString('hex'));
    assert.equal(session1.sessionId, sessionId);
  });
  
  it('should derive different keys for different session IDs', () => {
    const masterKey = randomBytes(32);
    
    const session1 = deriveSessionKey(masterKey, 'session-001');
    const session2 = deriveSessionKey(masterKey, 'session-002');
    
    // Different session IDs → different keys
    assert.notEqual(session1.privateKeyRaw.toString('hex'), session2.privateKeyRaw.toString('hex'));
  });
  
  it('should create a SessionManager and rotate sessions', () => {
    const { privateKeyRaw } = generateKeypair();
    
    const manager = new SessionManager({
      masterPrivateKeyRaw: privateKeyRaw,
      maxMessages: 5,
      maxAgeMs: 10000,
    });
    
    const session1Id = manager.sessionId;
    const session1PubKey = manager.getPublicKeyRaw();
    
    // Sign 5 messages
    for (let i = 0; i < 5; i++) {
      manager.incrementMessageCount();
    }
    
    // Should rotate on next getPrivateKey()
    assert.equal(manager.shouldRotate(), true);
    
    manager.getPrivateKey(); // Triggers rotation
    
    const session2Id = manager.sessionId;
    const session2PubKey = manager.getPublicKeyRaw();
    
    // New session should be different
    assert.notEqual(session1Id, session2Id);
    assert.notEqual(session1PubKey.toString('hex'), session2PubKey.toString('hex'));
    assert.equal(manager.messageCount, 0); // Reset counter
  });
  
  it('should export and import session state', () => {
    const { privateKeyRaw } = generateKeypair();
    
    const manager1 = new SessionManager({
      masterPrivateKeyRaw: privateKeyRaw,
      maxMessages: 100,
    });
    
    manager1.incrementMessageCount();
    manager1.incrementMessageCount();
    
    const exported = manager1.export();
    
    const manager2 = new SessionManager({
      masterPrivateKeyRaw: privateKeyRaw,
      maxMessages: 100,
    });
    
    manager2.import(exported, privateKeyRaw);
    
    // State should match
    assert.equal(manager2.sessionId, manager1.sessionId);
    assert.equal(manager2.messageCount, 2);
    assert.equal(manager2.publicKeyRaw.toString('hex'), manager1.publicKeyRaw.toString('hex'));
  });
  
  it('should generate and verify challenge-response', () => {
    const { privateKey, publicKey } = generateKeypair();
    
    const challenge = generateChallenge();
    assert.ok(challenge.challenge);
    assert.ok(challenge.timestamp);
    
    const signature = signChallenge(challenge, privateKey);
    assert.ok(signature);
    
    const result = verifyChallenge(challenge, signature, publicKey);
    assert.equal(result.valid, true);
  });
  
  it('should reject expired challenges', async () => {
    const { privateKey, publicKey } = generateKeypair();
    
    const challenge = {
      challenge: randomBytes(32).toString('hex'),
      timestamp: new Date(Date.now() - 10000).toISOString(), // 10 seconds ago
    };
    
    const signature = signChallenge(challenge, privateKey);
    
    // Max age 5 seconds — should reject
    const result = verifyChallenge(challenge, signature, publicKey, 5000);
    assert.equal(result.valid, false);
    assert.ok(result.error.includes('expired'));
  });
  
  it('should reject invalid challenge signatures', () => {
    const { privateKey, publicKey } = generateKeypair();
    const { publicKey: wrongKey } = generateKeypair();
    
    const challenge = generateChallenge();
    const signature = signChallenge(challenge, privateKey);
    
    // Wrong public key
    const result = verifyChallenge(challenge, signature, wrongKey);
    assert.equal(result.valid, false);
    assert.ok(result.error.includes('Invalid'));
  });
});
