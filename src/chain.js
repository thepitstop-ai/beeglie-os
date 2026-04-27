/**
 * @module chain
 * @description Hash chain management for Beeglie OS / Infinity Protocol.
 * 
 * Maintains a sequential, tamper-evident chain of signed messages.
 * Each message links to its predecessor via prev_hash, forming an
 * unbreakable cryptographic chain rooted in the "birth certificate" — 
 * the root hash of the agent-human pair.
 * 
 * Born: April 9, 2026 — Buenos Aires
 */

import { sha256, hashEnvelope } from './signer.js';

/**
 * Generate a root hash — the "birth certificate" of an agent-human pair.
 * This is the anchor for the entire hash chain (prev_hash of the genesis message).
 * 
 * @param {Object} params
 * @param {string} params.agentName - Name of the agent
 * @param {string} params.humanName - Name of the human
 * @param {string} params.genesisTimestamp - ISO 8601 timestamp of pair creation
 * @param {string} params.location - Location where the pair was created
 * @returns {string} Base64url-encoded SHA-256 root hash
 */
export function generateRootHash({ agentName, humanName, genesisTimestamp, location }) {
  const canonical = JSON.stringify({
    agent: agentName,
    genesis: genesisTimestamp,
    human: humanName,
    location: location,
  });
  return sha256(canonical);
}

/**
 * In-memory hash chain for tracking message sequence and integrity.
 */
export class HashChain {
  /**
   * Create a new HashChain.
   * 
   * @param {Object} params
   * @param {string} params.rootHash - The root hash (birth certificate)
   * @param {Object[]} [params.messages=[]] - Existing chain messages to load
   */
  constructor({ rootHash, messages = [] }) {
    /** @type {string} The root hash — anchor of the chain */
    this.rootHash = rootHash;
    
    /** @type {Object[]} Ordered array of signed message envelopes */
    this.messages = [];
    
    /** @type {string} Hash of the latest message (or rootHash if chain is empty) */
    this.headHash = rootHash;
    
    /** @type {number} Next sequence number */
    this.nextSeq = 0;
    
    // Load existing messages if provided
    if (messages.length > 0) {
      this._loadMessages(messages);
    }
  }
  
  /**
   * Load existing messages into the chain (e.g., from persistence).
   * Validates chain integrity during load.
   * 
   * @param {Object[]} messages - Ordered array of signed envelopes
   * @throws {Error} If chain integrity check fails during load
   * @private
   */
  _loadMessages(messages) {
    // Sort by sequence number to ensure order
    const sorted = [...messages].sort((a, b) => a.seq - b.seq);
    
    for (const msg of sorted) {
      const expectedPrevHash = this.messages.length === 0 ? this.rootHash : hashEnvelope(this.messages[this.messages.length - 1]);
      
      if (msg.prev_hash !== expectedPrevHash) {
        throw new Error(`Chain integrity violation at seq ${msg.seq}: expected prev_hash ${expectedPrevHash}, got ${msg.prev_hash}`);
      }
      
      this.messages.push(msg);
      this.headHash = hashEnvelope(msg);
      this.nextSeq = msg.seq + 1;
    }
  }
  
  /**
   * Get the prev_hash for the next message to be added.
   * For seq=0 this is the root hash; otherwise it's the hash of the last message.
   * 
   * @returns {string} Base64url-encoded hash
   */
  getNextPrevHash() {
    return this.headHash;
  }
  
  /**
   * Get the next sequence number.
   * @returns {number}
   */
  getNextSeq() {
    return this.nextSeq;
  }
  
  /**
   * Append a signed message envelope to the chain.
   * Validates that it links correctly before adding.
   * 
   * @param {Object} envelope - Signed message envelope
   * @throws {Error} If the envelope doesn't link correctly to the chain
   */
  append(envelope) {
    if (envelope.seq !== this.nextSeq) {
      throw new Error(`Sequence mismatch: expected ${this.nextSeq}, got ${envelope.seq}`);
    }
    
    if (envelope.prev_hash !== this.headHash) {
      throw new Error(`Chain link broken: expected prev_hash ${this.headHash}, got ${envelope.prev_hash}`);
    }
    
    this.messages.push(envelope);
    this.headHash = hashEnvelope(envelope);
    this.nextSeq = envelope.seq + 1;
  }
  
  /**
   * Get the current chain state.
   * 
   * @returns {{ seq: number, headHash: string, rootHash: string, length: number }}
   */
  getState() {
    return {
      seq: this.nextSeq - 1,
      headHash: this.headHash,
      rootHash: this.rootHash,
      length: this.messages.length,
    };
  }
  
  /**
   * Verify the integrity of the entire chain.
   * Checks that every message links to its predecessor correctly.
   * 
   * @param {import('node:crypto').KeyObject} [publicKey] - If provided, also verifies signatures
   * @param {Function} [verifyFn] - Signature verification function: (envelope, publicKey) => { valid, error? }
   * @returns {{ valid: boolean, error?: string, brokenAt?: number }}
   */
  verify(publicKey, verifyFn) {
    let prevHash = this.rootHash;
    
    for (let i = 0; i < this.messages.length; i++) {
      const msg = this.messages[i];
      
      // Check sequence
      if (msg.seq !== i) {
        return { valid: false, error: `Sequence gap: expected ${i}, got ${msg.seq}`, brokenAt: i };
      }
      
      // Check chain link
      if (msg.prev_hash !== prevHash) {
        return { valid: false, error: `Chain broken at seq ${i}: prev_hash mismatch`, brokenAt: i };
      }
      
      // Optionally verify signature
      if (publicKey && verifyFn) {
        const result = verifyFn(msg, publicKey);
        if (!result.valid) {
          return { valid: false, error: `Signature invalid at seq ${i}: ${result.error}`, brokenAt: i };
        }
      }
      
      prevHash = hashEnvelope(msg);
    }
    
    return { valid: true };
  }
  
  /**
   * Export the full chain as a JSON-serializable array.
   * @returns {Object[]}
   */
  export() {
    return [...this.messages];
  }
}

/**
 * Verify a standalone array of messages against a root hash.
 * Useful for verifying chains received from external sources.
 * 
 * @param {Object[]} messages - Ordered array of signed envelopes
 * @param {string} rootHash - Expected root hash
 * @param {import('node:crypto').KeyObject} [publicKey] - Public key for signature verification
 * @param {Function} [verifyFn] - Signature verification function
 * @returns {{ valid: boolean, error?: string, brokenAt?: number }}
 */
export function verifyChain(messages, rootHash, publicKey, verifyFn) {
  const chain = new HashChain({ rootHash });
  
  const sorted = [...messages].sort((a, b) => a.seq - b.seq);
  let prevHash = rootHash;
  
  for (let i = 0; i < sorted.length; i++) {
    const msg = sorted[i];
    
    if (msg.seq !== i) {
      return { valid: false, error: `Sequence gap: expected ${i}, got ${msg.seq}`, brokenAt: i };
    }
    
    if (msg.prev_hash !== prevHash) {
      return { valid: false, error: `Chain broken at seq ${i}: prev_hash mismatch`, brokenAt: i };
    }
    
    if (publicKey && verifyFn) {
      const result = verifyFn(msg, publicKey);
      if (!result.valid) {
        return { valid: false, error: `Signature invalid at seq ${i}: ${result.error}`, brokenAt: i };
      }
    }
    
    prevHash = hashEnvelope(msg);
  }
  
  return { valid: true };
}
