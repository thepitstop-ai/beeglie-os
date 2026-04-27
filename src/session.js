/**
 * @module session
 * @description Session key management for the Infinity Protocol.
 * 
 * Provides ephemeral session keys derived from master keypairs,
 * session rotation, persistence, and challenge-response authentication.
 * 
 * Use cases:
 * - Derive short-lived signing keys from master identity
 * - Rotate sessions automatically after N messages or T time
 * - Export/import session state for multi-device sync
 * - Challenge-response handshakes for trust establishment
 * 
 * Born: April 10, 2026 — Buenos Aires
 */

import { createHash, randomBytes, createPublicKey } from 'node:crypto';
import { privateKeyFromRaw, publicKeyFromRaw } from './keys.js';
import { signMessage, verifyMessage, sha256 } from './signer.js';

/**
 * Derive a session keypair from a master keypair using HKDF-style derivation.
 * 
 * @param {Buffer} masterPrivateKeyRaw - 32-byte master private key
 * @param {string} sessionId - Unique session identifier (e.g., timestamp or counter)
 * @param {string} [salt='infinity-session'] - Salt for key derivation
 * @returns {{ privateKeyRaw: Buffer, publicKeyRaw: Buffer, sessionId: string }}
 */
export function deriveSessionKey(masterPrivateKeyRaw, sessionId, salt = 'infinity-session') {
  // Derive session seed using HKDF-like construction
  const info = `${salt}:${sessionId}`;
  const hmac = createHash('sha256')
    .update(masterPrivateKeyRaw)
    .update(info)
    .digest();
  
  // Use first 32 bytes as session private key seed
  const privateKeyRaw = hmac.subarray(0, 32);
  
  // Reconstruct key objects to get the corresponding public key
  const privateKey = privateKeyFromRaw(privateKeyRaw);
  const publicKey = createPublicKey(privateKey);
  const publicKeyRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  
  return { privateKeyRaw, publicKeyRaw, sessionId };
}

/**
 * Session manager — handles session lifecycle, rotation, and persistence.
 */
export class SessionManager {
  /**
   * Create a SessionManager.
   * 
   * @param {Object} config
   * @param {Buffer} config.masterPrivateKeyRaw - Master private key (32 bytes)
   * @param {number} [config.maxMessages=1000] - Rotate after this many messages
   * @param {number} [config.maxAgeMs=86400000] - Rotate after this many ms (default: 24h)
   */
  constructor({ masterPrivateKeyRaw, maxMessages = 1000, maxAgeMs = 86400000 }) {
    this.masterPrivateKeyRaw = masterPrivateKeyRaw;
    this.maxMessages = maxMessages;
    this.maxAgeMs = maxAgeMs;
    
    // Current session state
    this.sessionId = null;
    this.privateKeyRaw = null;
    this.publicKeyRaw = null;
    this.messageCount = 0;
    this.createdAt = null;
    
    // Start first session
    this.rotate();
  }
  
  /**
   * Rotate to a new session key.
   * Derives a fresh session key from the master key.
   * 
   * @returns {{ sessionId: string, publicKeyRaw: Buffer }}
   */
  rotate() {
    const sessionId = `session-${Date.now()}-${randomBytes(4).toString('hex')}`;
    const derived = deriveSessionKey(this.masterPrivateKeyRaw, sessionId);
    
    this.sessionId = derived.sessionId;
    this.privateKeyRaw = derived.privateKeyRaw;
    this.publicKeyRaw = derived.publicKeyRaw;
    this.messageCount = 0;
    this.createdAt = Date.now();
    
    return { sessionId: this.sessionId, publicKeyRaw: this.publicKeyRaw };
  }
  
  /**
   * Check if the current session should be rotated.
   * 
   * @returns {boolean} True if rotation is needed
   */
  shouldRotate() {
    const age = Date.now() - this.createdAt;
    return this.messageCount >= this.maxMessages || age >= this.maxAgeMs;
  }
  
  /**
   * Get the current session private key.
   * Auto-rotates if needed.
   * 
   * @returns {import('node:crypto').KeyObject} Session private key
   */
  getPrivateKey() {
    if (this.shouldRotate()) {
      this.rotate();
    }
    return privateKeyFromRaw(this.privateKeyRaw);
  }
  
  /**
   * Get the current session public key.
   * 
   * @returns {Buffer} 32-byte session public key
   */
  getPublicKeyRaw() {
    return this.publicKeyRaw;
  }
  
  /**
   * Increment message counter (call after signing each message).
   */
  incrementMessageCount() {
    this.messageCount++;
  }
  
  /**
   * Export session state for persistence.
   * 
   * @returns {Object} Serializable session state
   */
  export() {
    return {
      sessionId: this.sessionId,
      publicKeyHex: this.publicKeyRaw.toString('hex'),
      privateKeyHex: this.privateKeyRaw.toString('hex'),
      messageCount: this.messageCount,
      createdAt: this.createdAt,
      maxMessages: this.maxMessages,
      maxAgeMs: this.maxAgeMs,
    };
  }
  
  /**
   * Import session state from persistence.
   * 
   * @param {Object} state - Previously exported session state
   * @param {Buffer} masterPrivateKeyRaw - Master private key for validation
   */
  import(state, masterPrivateKeyRaw) {
    this.masterPrivateKeyRaw = masterPrivateKeyRaw;
    this.sessionId = state.sessionId;
    this.publicKeyRaw = Buffer.from(state.publicKeyHex, 'hex');
    this.privateKeyRaw = Buffer.from(state.privateKeyHex, 'hex');
    this.messageCount = state.messageCount;
    this.createdAt = state.createdAt;
    this.maxMessages = state.maxMessages;
    this.maxAgeMs = state.maxAgeMs;
  }
}

/**
 * Generate a cryptographic challenge for authentication.
 * 
 * @param {number} [bytes=32] - Challenge size in bytes
 * @returns {{ challenge: string, timestamp: string }} Challenge object
 */
export function generateChallenge(bytes = 32) {
  return {
    challenge: randomBytes(bytes).toString('hex'),
    timestamp: new Date().toISOString(),
  };
}

/**
 * Sign a challenge with a private key.
 * 
 * @param {Object} challenge - Challenge object from generateChallenge()
 * @param {import('node:crypto').KeyObject} privateKey - Signing key
 * @returns {string} Base64url signature
 */
export function signChallenge(challenge, privateKey) {
  const canonical = JSON.stringify(challenge, Object.keys(challenge).sort());
  return signMessage(canonical, privateKey);
}

/**
 * Verify a signed challenge response.
 * 
 * @param {Object} challenge - Original challenge
 * @param {string} signature - Base64url signature
 * @param {import('node:crypto').KeyObject} publicKey - Signer's public key
 * @param {number} [maxAgeMs=300000] - Max age for challenge (default: 5 min)
 * @returns {{ valid: boolean, error?: string }}
 */
export function verifyChallenge(challenge, signature, publicKey, maxAgeMs = 300000) {
  // Check timestamp freshness
  const age = Date.now() - new Date(challenge.timestamp).getTime();
  if (age > maxAgeMs) {
    return { valid: false, error: `Challenge expired (age: ${age}ms, max: ${maxAgeMs}ms)` };
  }
  
  // Verify signature
  const canonical = JSON.stringify(challenge, Object.keys(challenge).sort());
  const valid = verifyMessage(canonical, signature, publicKey);
  
  if (!valid) {
    return { valid: false, error: 'Invalid challenge signature' };
  }
  
  return { valid: true };
}
