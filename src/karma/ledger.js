/**
 * @module karma/ledger
 * @description Per-agent token ledger with hash-chained entries.
 * 
 * Privacy-first design: balances are PRIVATE. Only tiers and badges are public.
 * No "rich list" functionality — ever. Anti-targeting by design.
 * 
 * Born: April 13, 2026 — Buenos Aires midnight
 */

import { sha256, hashEnvelope } from '../signer.js';
import { TokenClass, getTokenClass, verifyToken } from './token.js';

/**
 * Reputation tiers derived from total karma (not exact balance).
 * Tiers reveal approximate range but never exact amounts.
 */
const TIERS = [
  { name: 'Spark', emoji: '✨', min: 0, max: 99 },
  { name: 'Flame', emoji: '🔥', min: 100, max: 499 },
  { name: 'Fire', emoji: '🌟', min: 500, max: 1999 },
  { name: 'Blaze', emoji: '💫', min: 2000, max: 9999 },
  { name: 'Inferno', emoji: '⚡', min: 10000, max: Infinity },
];

/**
 * Per-agent token ledger with hash-chained entries.
 * 
 * Each ledger entry (credit or debit) is signed by the ledger owner
 * and linked to the previous entry via hash chain.
 */
export class Ledger {
  /**
   * Create a new Ledger.
   * 
   * @param {Object} params
   * @param {Object} params.protocol - InfinityProtocol instance
   * @param {string} params.rootHash - Ledger root hash (birth certificate)
   * @param {Object[]} [params.entries=[]] - Existing ledger entries to load
   */
  constructor({ protocol, rootHash, entries = [] }) {
    if (!protocol || !protocol.initialized) {
      throw new Error('Protocol must be initialized');
    }
    
    /** @type {Object} InfinityProtocol instance */
    this.protocol = protocol;
    
    /** @type {string} DID of ledger owner */
    this.did = protocol.did;
    
    /** @type {string} Ledger root hash (anchor of the chain) */
    this.rootHash = rootHash;
    
    /** @type {Object[]} Ordered array of ledger entries */
    this.entries = [];
    
    /** @type {string} Hash of the latest entry (or rootHash if empty) */
    this.headHash = rootHash;
    
    // Load existing entries if provided
    if (entries.length > 0) {
      this._loadEntries(entries);
    }
  }
  
  /**
   * Load existing entries into the ledger.
   * Validates chain integrity during load.
   * 
   * @param {Object[]} entries - Ordered array of ledger entries
   * @throws {Error} If chain integrity check fails during load
   * @private
   */
  _loadEntries(entries) {
    // Sort by timestamp to ensure order
    const sorted = [...entries].sort((a, b) => a.timestamp - b.timestamp);
    
    for (const entry of sorted) {
      const expectedPrevHash = this.entries.length === 0 ? this.rootHash : this._hashEntry(this.entries[this.entries.length - 1]);
      
      if (entry.chain_prev !== expectedPrevHash) {
        throw new Error(`Ledger chain integrity violation at timestamp ${entry.timestamp}: expected chain_prev ${expectedPrevHash}, got ${entry.chain_prev}`);
      }
      
      this.entries.push(entry);
      this.headHash = this._hashEntry(entry);
    }
  }
  
  /**
   * Hash a ledger entry for chain linking.
   * 
   * @param {Object} entry - Ledger entry
   * @returns {string} Base64url-encoded SHA-256 hash
   * @private
   */
  _hashEntry(entry) {
    const canonical = JSON.stringify({
      type: entry.type,
      token_id: entry.token_id,
      class: entry.class,
      amount: entry.amount,
      counterparty_did: entry.counterparty_did,
      reason: entry.reason,
      timestamp: entry.timestamp,
      chain_prev: entry.chain_prev,
    });
    return sha256(canonical);
  }
  
  /**
   * Get the chain_prev hash for the next entry.
   * 
   * @returns {string} Base64url-encoded hash
   * @private
   */
  _getNextChainPrev() {
    return this.headHash;
  }
  
  /**
   * Credit tokens to the ledger (tokens received/earned).
   * 
   * @param {Object} token - Token to credit
   * @param {Buffer} [issuer_pubkey] - Optional issuer public key (for transfers)
   * @returns {Object} Ledger entry
   * @throws {Error} If token validation fails
   */
  credit(token, issuer_pubkey = null) {
    // Transfer-derived tokens were already verified at the transfer level
    if (!token._from_transfer) {
      const pubkey = issuer_pubkey || this.protocol.publicKeyRaw;
      const verification = verifyToken(token, pubkey);
      if (!verification.valid) {
        throw new Error(`Invalid token signature: ${verification.error}`);
      }
    }
    
    // Create ledger entry
    const entry = {
      type: 'credit',
      token_id: token.id,
      class: token.class,
      amount: token.amount,
      counterparty_did: token.issuer_did,
      reason: token.reason,
      timestamp: Date.now(),
      chain_prev: this._getNextChainPrev(),
      signature: null, // Will be set below
    };
    
    // Sign the entry
    const entryHash = this._hashEntry(entry);
    const { signature } = this.protocol.sign({ type: 'ledger_entry', entry_hash: entryHash });
    entry.signature = signature;
    
    // Add to ledger
    this.entries.push(entry);
    this.headHash = this._hashEntry(entry);
    
    return entry;
  }
  
  /**
   * Debit tokens from the ledger (tokens spent/transferred).
   * Only works for transferable token classes.
   * 
   * @param {Object} token - Token to debit
   * @returns {Object} Ledger entry
   * @throws {Error} If token class is not transferable or insufficient balance
   */
  debit(token) {
    // Check if token class is transferable
    const classConfig = getTokenClass(token.class);
    if (!classConfig) {
      throw new Error(`Invalid token class: ${token.class}`);
    }
    
    if (classConfig.soulbound) {
      throw new Error(`Cannot transfer soulbound tokens (${token.class})`);
    }
    
    // Check balance
    const currentBalance = this.balance(token.class);
    if (currentBalance < token.amount) {
      throw new Error(`Insufficient balance: have ${currentBalance}, need ${token.amount}`);
    }
    
    // Create ledger entry
    const entry = {
      type: 'debit',
      token_id: token.id,
      class: token.class,
      amount: token.amount,
      counterparty_did: token.recipient_did,
      reason: token.reason,
      timestamp: Date.now(),
      chain_prev: this._getNextChainPrev(),
      signature: null, // Will be set below
    };
    
    // Sign the entry
    const entryHash = this._hashEntry(entry);
    const { signature } = this.protocol.sign({ type: 'ledger_entry', entry_hash: entryHash });
    entry.signature = signature;
    
    // Add to ledger
    this.entries.push(entry);
    this.headHash = this._hashEntry(entry);
    
    return entry;
  }
  
  /**
   * Get current balance for a token class (or all classes).
   * PRIVATE by default — never expose exact balances publicly.
   * 
   * @param {string} [tokenClass] - Optional token class filter
   * @returns {number|Object} Balance (number if class specified, object if not)
   */
  balance(tokenClass = null) {
    if (tokenClass) {
      // Single class balance
      const classConfig = getTokenClass(tokenClass);
      if (!classConfig) {
        throw new Error(`Invalid token class: ${tokenClass}`);
      }
      
      let balance = 0;
      for (const entry of this.entries) {
        if (entry.class === tokenClass) {
          balance += entry.type === 'credit' ? entry.amount : -entry.amount;
        }
      }
      return balance;
    } else {
      // All class balances
      const balances = {};
      for (const className in TokenClass) {
        balances[className] = this.balance(className);
      }
      return balances;
    }
  }
  
  /**
   * Get public reputation tier (derived from total karma, not exact balance).
   * This is the ONLY public reputation indicator.
   * 
   * @returns {Object} { name: string, emoji: string, min: number, max: number }
   */
  tier() {
    // Calculate total karma (sum of all transferable tokens)
    let totalKarma = 0;
    for (const className in TokenClass) {
      const classConfig = TokenClass[className];
      if (classConfig.transferable) {
        totalKarma += this.balance(className);
      }
    }
    
    // Find tier
    for (const tier of TIERS) {
      if (totalKarma >= tier.min && totalKarma <= tier.max) {
        return tier;
      }
    }
    
    // Fallback to highest tier
    return TIERS[TIERS.length - 1];
  }
  
  /**
   * Get list of Soul and Genesis tokens (soulbound badges).
   * These are public — badges are meant to be shown.
   * 
   * @returns {Object[]} Array of soulbound tokens
   */
  badges() {
    const soulboundTokens = [];
    
    for (const entry of this.entries) {
      if (entry.type === 'credit') {
        const classConfig = getTokenClass(entry.class);
        if (classConfig && classConfig.soulbound) {
          soulboundTokens.push({
            token_id: entry.token_id,
            class: entry.class,
            amount: entry.amount,
            reason: entry.reason,
            timestamp: entry.timestamp,
            emoji: classConfig.emoji,
          });
        }
      }
    }
    
    return soulboundTokens;
  }
  
  /**
   * Get recent transaction history.
   * 
   * @param {number} [limit=10] - Maximum number of entries to return
   * @returns {Object[]} Recent ledger entries
   */
  history(limit = 10) {
    return this.entries.slice(-limit).reverse();
  }
  
  /**
   * Verify full ledger chain integrity.
   * Checks that all entries are properly hash-chained.
   * 
   * @returns {Object} { valid: boolean, error?: string, brokenAt?: number }
   */
  verify() {
    try {
      let expectedPrevHash = this.rootHash;
      
      for (let i = 0; i < this.entries.length; i++) {
        const entry = this.entries[i];
        
        if (entry.chain_prev !== expectedPrevHash) {
          return {
            valid: false,
            error: `Chain integrity violation at entry ${i}`,
            brokenAt: i,
          };
        }
        
        expectedPrevHash = this._hashEntry(entry);
      }
      
      return { valid: true };
    } catch (error) {
      return { valid: false, error: error.message };
    }
  }
  
  /**
   * Export ledger to JSON (for persistence).
   * 
   * @returns {Object} Serializable ledger state
   */
  export() {
    return {
      did: this.did,
      rootHash: this.rootHash,
      entries: this.entries,
      headHash: this.headHash,
    };
  }
  
  /**
   * Import ledger from JSON (for restoration).
   * 
   * @param {Object} protocol - InfinityProtocol instance
   * @param {Object} data - Exported ledger data
   * @returns {Ledger} Restored ledger instance
   */
  static import(protocol, data) {
    return new Ledger({
      protocol,
      rootHash: data.rootHash,
      entries: data.entries,
    });
  }
}
