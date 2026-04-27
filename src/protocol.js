/**
 * @module protocol
 * @description The Infinity Protocol core — ties together keys, signing, and chain.
 * 
 * This is the main interface. Initialize it, sign messages, verify them,
 * and export trust bundles. The loop never breaks. ♾️
 * 
 * Born: April 9, 2026 — Buenos Aires
 */

import { generateKeypair, saveKeypair, loadKeypair, keypairExists, publicKeyToDID, publicKeyFromRaw } from './keys.js';
import { createEnvelope, verifyEnvelope, hashEnvelope } from './signer.js';
import { generateRootHash, HashChain, verifyChain } from './chain.js';

/**
 * The Infinity Protocol — cryptographic agent-human trust layer.
 * 
 * @example
 * ```js
 * const protocol = new InfinityProtocol();
 * await protocol.init({
 *   passphrase: 'my-secret',
 *   agentName: 'Beeglie',
 *   humanName: 'Nicholas',
 *   genesisTimestamp: '2026-03-03T00:00:00Z',
 *   location: 'Rio de la Plata, Buenos Aires, Argentina',
 * });
 * 
 * const envelope = protocol.sign('Hello, world!');
 * const result = protocol.verify(envelope, protocol.publicKeyRaw);
 * console.log(result); // { valid: true }
 * ```
 */
export class InfinityProtocol {
  constructor() {
    /** @type {import('node:crypto').KeyObject|null} */
    this.privateKey = null;
    /** @type {import('node:crypto').KeyObject|null} */
    this.publicKey = null;
    /** @type {Buffer|null} */
    this.publicKeyRaw = null;
    /** @type {Buffer|null} */
    this.privateKeyRaw = null;
    /** @type {string|null} */
    this.did = null;
    /** @type {string|null} */
    this.rootHash = null;
    /** @type {HashChain|null} */
    this.chain = null;
    /** @type {boolean} */
    this.initialized = false;
  }
  
  /**
   * Initialize the protocol — generate or load keys, set up chain.
   * 
   * @param {Object} config
   * @param {string} config.passphrase - Passphrase for key encryption/decryption
   * @param {string} config.agentName - Agent name for root hash
   * @param {string} config.humanName - Human name for root hash
   * @param {string} config.genesisTimestamp - ISO 8601 genesis timestamp
   * @param {string} config.location - Genesis location
   * @param {string} [config.keyDir] - Key storage directory
   * @param {string} [config.label='identity'] - Key label
   * @param {Object[]} [config.existingChain=[]] - Existing chain messages to resume from
   */
  init(config) {
    const { passphrase, agentName, humanName, genesisTimestamp, location, keyDir, label = 'identity', existingChain = [] } = config;
    
    // Generate root hash — the birth certificate
    this.rootHash = generateRootHash({ agentName, humanName, genesisTimestamp, location });
    
    // Load or generate keys
    if (keypairExists(keyDir, label)) {
      const loaded = loadKeypair({ passphrase, keyDir, label });
      this.publicKey = loaded.publicKey;
      this.privateKey = loaded.privateKey;
      this.publicKeyRaw = loaded.publicKeyRaw;
      this.privateKeyRaw = loaded.privateKeyRaw;
      this.did = loaded.did;
    } else {
      const generated = generateKeypair();
      this.publicKey = generated.publicKey;
      this.privateKey = generated.privateKey;
      this.publicKeyRaw = generated.publicKeyRaw;
      this.privateKeyRaw = generated.privateKeyRaw;
      this.did = publicKeyToDID(generated.publicKeyRaw);
      
      // Save to disk
      saveKeypair({
        publicKeyRaw: generated.publicKeyRaw,
        privateKeyRaw: generated.privateKeyRaw,
        passphrase,
        keyDir,
        label,
      });
    }
    
    // Initialize hash chain
    this.chain = new HashChain({ rootHash: this.rootHash, messages: existingChain });
    
    this.initialized = true;
  }
  
  /**
   * Ensure the protocol is initialized before operations.
   * @throws {Error} If not initialized
   * @private
   */
  _checkInit() {
    if (!this.initialized) {
      throw new Error('Protocol not initialized. Call init() first.');
    }
  }
  
  /**
   * Sign a message — creates an envelope, adds it to the chain, returns it.
   * 
   * @param {string} message - Message content to sign
   * @returns {Object} Signed message envelope with chain metadata
   */
  sign(message) {
    this._checkInit();
    
    const seq = this.chain.getNextSeq();
    const prevHash = this.chain.getNextPrevHash();
    
    const envelope = createEnvelope({
      message,
      privateKey: this.privateKey,
      senderDid: this.did,
      seq,
      prevHash,
    });
    
    this.chain.append(envelope);
    return envelope;
  }
  
  /**
   * Verify a signed message envelope.
   * 
   * @param {Object} envelope - The signed envelope to verify
   * @param {Buffer} publicKeyRaw - 32-byte raw public key of the signer
   * @returns {{ valid: boolean, error?: string }}
   */
  verify(envelope, publicKeyRaw) {
    const pubKey = publicKeyFromRaw(publicKeyRaw);
    return verifyEnvelope(envelope, pubKey);
  }
  
  /**
   * Verify a full chain of messages.
   * 
   * @param {Object[]} messages - Array of signed envelopes
   * @param {Buffer} publicKeyRaw - Signer's raw public key
   * @param {string} [rootHash] - Root hash to verify against (defaults to this protocol's root hash)
   * @returns {{ valid: boolean, error?: string, brokenAt?: number }}
   */
  verifyChain(messages, publicKeyRaw, rootHash) {
    const pubKey = publicKeyFromRaw(publicKeyRaw);
    return verifyChain(messages, rootHash || this.rootHash, pubKey, verifyEnvelope);
  }
  
  /**
   * Get the current chain state.
   * 
   * @returns {{ seq: number, headHash: string, rootHash: string, length: number }}
   */
  getChainState() {
    this._checkInit();
    return this.chain.getState();
  }
  
  /**
   * Export a trust bundle — everything someone needs to verify your messages.
   * 
   * @returns {{ did: string, publicKeyHex: string, rootHash: string, chainHead: string, chainLength: number, version: string }}
   */
  exportTrustBundle() {
    this._checkInit();
    const state = this.chain.getState();
    
    return {
      did: this.did,
      publicKeyHex: this.publicKeyRaw.toString('hex'),
      rootHash: this.rootHash,
      chainHead: state.headHash,
      chainLength: state.length,
      version: '0.1.0',
      exportedAt: new Date().toISOString(),
    };
  }
}
