/**
 * @module karma/token
 * @description KarmaTokens — Post-quantum reputation tokens for beeglie-os.
 * 
 * Earned, never bought. Cryptographically signed. Hash-chained per-agent.
 * Five classes: Seed (🌱), Shield (🛡️), Soul (🌟), Genesis (🔥), Terra (🌍).
 * 
 * Born: April 13, 2026 — Buenos Aires midnight
 */

import { sha256, createEnvelope, verifyEnvelope } from '../signer.js';
import { publicKeyFromRaw } from '../keys.js';

/**
 * Token class definitions with properties.
 * 
 * @enum {Object}
 */
export const TokenClass = {
  SEED: {
    name: 'Seed',
    emoji: '🌱',
    transferable: true,
    soulbound: false,
    mintable: true,
    description: 'Basic currency. Earned through scans, activity, contributions.',
  },
  SHIELD: {
    name: 'Shield',
    emoji: '🛡️',
    transferable: true,
    soulbound: false,
    mintable: true,
    description: 'Security tokens. Earned through A+ Pitstop scores, vulnerability reports.',
  },
  SOUL: {
    name: 'Soul',
    emoji: '🌟',
    transferable: false,
    soulbound: true,
    mintable: true,
    description: 'Soulbound milestones. Non-transferable badges.',
  },
  GENESIS: {
    name: 'Genesis',
    emoji: '🔥',
    transferable: false,
    soulbound: true,
    mintable: true, // true in general, but minting has time-window constraints
    description: 'OG tokens. Time-limited minting window. Non-transferable.',
  },
  TERRA: {
    name: 'Terra',
    emoji: '🌍',
    transferable: true,
    soulbound: false,
    mintable: true,
    description: 'Human service tokens. Earned through verified real-world acts of kindness.',
  },
};

/**
 * Get token class configuration by name.
 * 
 * @param {string} className - Name of the class (case-insensitive)
 * @returns {Object|null} Token class config or null if not found
 */
export function getTokenClass(className) {
  const normalized = className.toUpperCase();
  return TokenClass[normalized] || null;
}

/**
 * Create a deterministic token ID from token content.
 * Token IDs are SHA-256 hashes of the canonical token data (not random UUIDs).
 * 
 * @param {Object} params
 * @param {string} params.class - Token class name
 * @param {number} params.amount - Token amount
 * @param {string} params.issuer_did - Issuer DID
 * @param {string} params.recipient_did - Recipient DID
 * @param {string} params.reason - Reason for issuance
 * @param {number} params.timestamp - Unix timestamp
 * @param {Object} [params.evidence] - Optional evidence object
 * @returns {string} Deterministic token ID (base64url hash)
 */
export function generateTokenId({ class: tokenClass, amount, issuer_did, recipient_did, reason, timestamp, evidence }) {
  const canonical = JSON.stringify({
    class: tokenClass,
    amount,
    issuer_did,
    recipient_did,
    reason,
    timestamp,
    evidence: evidence || null,
  });
  return sha256(canonical);
}

/**
 * Create a new KarmaToken.
 * 
 * Token structure:
 * {
 *   id: string,           // Deterministic hash of content
 *   class: string,        // SEED|SHIELD|SOUL|GENESIS|TERRA
 *   amount: number,       // Integer amount (no decimals)
 *   issuer_did: string,   // DID of issuer
 *   recipient_did: string,// DID of recipient
 *   reason: string,       // Human-readable reason
 *   evidence: Object?,    // Optional evidence (required for Terra)
 *   timestamp: number,    // Unix timestamp
 *   signature: string,    // Issuer's signature
 *   chain_prev: string,   // Hash of previous token in ledger chain
 * }
 * 
 * @param {Object} protocol - InfinityProtocol instance (for signing)
 * @param {string} recipient_did - Recipient DID
 * @param {string} tokenClass - Token class name (SEED|SHIELD|SOUL|GENESIS|TERRA)
 * @param {number} amount - Token amount (must be positive integer)
 * @param {string} reason - Reason for issuance
 * @param {string} chain_prev - Hash of previous token in recipient's ledger chain
 * @param {Object} [evidence] - Optional evidence object
 * @returns {Object} Signed token
 * @throws {Error} If validation fails
 */
export function createToken(protocol, recipient_did, tokenClass, amount, reason, chain_prev, evidence = null) {
  // Validate inputs
  if (!protocol || !protocol.initialized) {
    throw new Error('Protocol must be initialized');
  }
  
  const classConfig = getTokenClass(tokenClass);
  if (!classConfig) {
    throw new Error(`Invalid token class: ${tokenClass}`);
  }
  
  if (!Number.isInteger(amount) || amount <= 0) {
    throw new Error('Amount must be a positive integer');
  }
  
  if (!reason || typeof reason !== 'string') {
    throw new Error('Reason is required');
  }
  
  if (!recipient_did || typeof recipient_did !== 'string') {
    throw new Error('Recipient DID is required');
  }
  
  if (!chain_prev || typeof chain_prev !== 'string') {
    throw new Error('chain_prev is required for hash chain integrity');
  }
  
  const timestamp = Date.now();
  const issuer_did = protocol.did;
  
  // Generate deterministic token ID
  const id = generateTokenId({
    class: tokenClass,
    amount,
    issuer_did,
    recipient_did,
    reason,
    timestamp,
    evidence,
  });
  
  // Build token payload
  const tokenPayload = {
    id,
    class: tokenClass,
    amount,
    issuer_did,
    recipient_did,
    reason,
    evidence,
    timestamp,
    chain_prev,
  };
  
  // Sign the token using protocol's signing method
  // Stringify the payload for deterministic signing
  const messageStr = JSON.stringify(tokenPayload, Object.keys(tokenPayload).sort());
  
  const envelope = createEnvelope({
    message: messageStr,
    privateKey: protocol.privateKey,
    senderDid: protocol.did,
    seq: 0,
    prevHash: chain_prev,
  });
  
  // Build final token with signature and envelope metadata
  const token = {
    ...tokenPayload,
    signature: envelope.signature,
    envelope_timestamp: envelope.timestamp,
    envelope_sender_did: envelope.sender_did,
  };
  
  return token;
}

/**
 * Verify a KarmaToken's signature.
 * 
 * @param {Object} token - Token to verify
 * @param {Buffer} issuer_public_key - Issuer's public key (raw 32-byte buffer)
 * @returns {Object} { valid: boolean, error?: string }
 */
export function verifyToken(token, issuer_public_key) {
  try {
    // Validate token structure
    const requiredFields = ['id', 'class', 'amount', 'issuer_did', 'recipient_did', 'reason', 'timestamp', 'signature', 'chain_prev', 'envelope_timestamp', 'envelope_sender_did'];
    for (const field of requiredFields) {
      if (!(field in token)) {
        return { valid: false, error: `Missing required field: ${field}` };
      }
    }
    
    // Validate token class
    const classConfig = getTokenClass(token.class);
    if (!classConfig) {
      return { valid: false, error: `Invalid token class: ${token.class}` };
    }
    
    // Validate amount
    if (!Number.isInteger(token.amount) || token.amount <= 0) {
      return { valid: false, error: 'Amount must be a positive integer' };
    }
    
    // Rebuild the token payload (without signature/envelope metadata)
    const tokenPayload = {
      id: token.id,
      class: token.class,
      amount: token.amount,
      issuer_did: token.issuer_did,
      recipient_did: token.recipient_did,
      reason: token.reason,
      evidence: token.evidence,
      timestamp: token.timestamp,
      chain_prev: token.chain_prev,
    };
    
    // Stringify the same way as createToken
    const messageStr = JSON.stringify(tokenPayload, Object.keys(tokenPayload).sort());
    
    // Reconstruct the original envelope structure
    const envelope = {
      message: messageStr,
      timestamp: token.envelope_timestamp,
      sender_did: token.envelope_sender_did,
      seq: 0,
      prev_hash: token.chain_prev,
      signature: token.signature,
    };
    
    // Convert Buffer to KeyObject if needed
    const publicKey = Buffer.isBuffer(issuer_public_key) ? publicKeyFromRaw(issuer_public_key) : issuer_public_key;
    
    const result = verifyEnvelope(envelope, publicKey);
    return result;
    
  } catch (error) {
    return { valid: false, error: error.message };
  }
}
