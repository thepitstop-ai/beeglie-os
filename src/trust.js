/**
 * @module trust
 * @description Trust bundle creation, verification, and exchange for the Infinity Protocol.
 * 
 * Trust bundles are portable attestations containing:
 * - DID:key identifier
 * - Public key (raw Ed25519)
 * - Root hash (agent-human birth certificate)
 * - Chain head hash (latest message hash)
 * - Chain length (message count)
 * 
 * Use cases:
 * - Share trust bundles via QR codes for in-person key exchange
 * - Verify remote agent/human pairs before establishing communication
 * - Detect drift or tampering by comparing local vs remote chain state
 * 
 * Born: April 10, 2026 — Buenos Aires
 */

import { publicKeyFromRaw } from './keys.js';
import { verifyEnvelope } from './signer.js';
import { verifyChain } from './chain.js';

/**
 * Create a trust bundle from an InfinityProtocol instance.
 * 
 * @param {import('./protocol.js').InfinityProtocol} protocol - Initialized protocol instance
 * @returns {Object} Trust bundle object
 */
export function createTrustBundle(protocol) {
  if (!protocol.initialized) {
    throw new Error('Protocol not initialized — call init() first');
  }
  
  const state = protocol.getChainState();
  
  return {
    version: '0.1.0',
    did: protocol.did,
    publicKeyHex: protocol.publicKeyRaw.toString('hex'),
    rootHash: protocol.rootHash,
    chainHead: state.headHash,
    chainLength: state.length,
    exportedAt: new Date().toISOString(),
  };
}

/**
 * Verify a trust bundle's internal consistency.
 * Does NOT verify chain messages — only checks bundle structure.
 * 
 * @param {Object} bundle - Trust bundle to verify
 * @returns {{ valid: boolean, error?: string }}
 */
export function verifyTrustBundle(bundle) {
  // Check required fields
  const required = ['version', 'did', 'publicKeyHex', 'rootHash', 'chainHead', 'chainLength'];
  for (const field of required) {
    if (bundle[field] === undefined || bundle[field] === null) {
      return { valid: false, error: `Missing required field: ${field}` };
    }
  }
  
  // Validate public key format
  try {
    const publicKeyRaw = Buffer.from(bundle.publicKeyHex, 'hex');
    if (publicKeyRaw.length !== 32) {
      return { valid: false, error: 'Invalid public key length (expected 32 bytes)' };
    }
    
    // Try to reconstruct key object (will throw if invalid)
    publicKeyFromRaw(publicKeyRaw);
  } catch (err) {
    return { valid: false, error: `Invalid public key: ${err.message}` };
  }
  
  // Validate DID format
  if (!bundle.did.startsWith('did:key:z')) {
    return { valid: false, error: 'Invalid DID format (expected did:key:z...)' };
  }
  
  // Validate chain length is non-negative
  if (bundle.chainLength < 0) {
    return { valid: false, error: 'Invalid chain length (must be >= 0)' };
  }
  
  return { valid: true };
}

/**
 * Compare two trust bundles to detect drift or tampering.
 * 
 * @param {Object} local - Local trust bundle
 * @param {Object} remote - Remote trust bundle
 * @returns {{ match: boolean, differences: string[] }}
 */
export function compareTrustBundles(local, remote) {
  const differences = [];
  
  // Identity mismatch
  if (local.did !== remote.did) {
    differences.push(`DID mismatch: local=${local.did}, remote=${remote.did}`);
  }
  
  if (local.publicKeyHex !== remote.publicKeyHex) {
    differences.push(`Public key mismatch: local=${local.publicKeyHex}, remote=${remote.publicKeyHex}`);
  }
  
  // Root hash mismatch (critical — indicates different agent-human pair)
  if (local.rootHash !== remote.rootHash) {
    differences.push(`ROOT HASH MISMATCH: local=${local.rootHash}, remote=${remote.rootHash} (CRITICAL: different identity origin)`);
  }
  
  // Chain drift detection
  if (local.chainHead !== remote.chainHead) {
    differences.push(`Chain head drift: local=${local.chainHead}, remote=${remote.chainHead}`);
  }
  
  if (local.chainLength !== remote.chainLength) {
    differences.push(`Chain length drift: local=${local.chainLength}, remote=${remote.chainLength}`);
  }
  
  return {
    match: differences.length === 0,
    differences,
  };
}

/**
 * Encode a trust bundle as a compact JSON string suitable for QR codes.
 * 
 * @param {Object} bundle - Trust bundle
 * @returns {string} Minified JSON string
 */
export function encodeTrustBundleForQR(bundle) {
  // Compact representation for QR codes
  return JSON.stringify({
    v: bundle.version,
    did: bundle.did,
    pk: bundle.publicKeyHex,
    rh: bundle.rootHash,
    ch: bundle.chainHead,
    cl: bundle.chainLength,
    ts: bundle.exportedAt,
  });
}

/**
 * Decode a trust bundle from QR code JSON string.
 * 
 * @param {string} qrData - JSON string from QR code
 * @returns {Object} Trust bundle
 */
export function decodeTrustBundleFromQR(qrData) {
  const compact = JSON.parse(qrData);
  
  return {
    version: compact.v,
    did: compact.did,
    publicKeyHex: compact.pk,
    rootHash: compact.rh,
    chainHead: compact.ch,
    chainLength: compact.cl,
    exportedAt: compact.ts,
  };
}

/**
 * Verify a full chain against a trust bundle.
 * Checks that the provided messages match the bundle's chain state.
 * 
 * @param {Object[]} messages - Ordered array of signed envelopes
 * @param {Object} bundle - Trust bundle to verify against
 * @returns {{ valid: boolean, error?: string, brokenAt?: number }}
 */
export function verifyChainAgainstBundle(messages, bundle) {
  // First verify the bundle itself
  const bundleResult = verifyTrustBundle(bundle);
  if (!bundleResult.valid) {
    return { valid: false, error: `Invalid trust bundle: ${bundleResult.error}` };
  }
  
  // Check chain length matches
  if (messages.length !== bundle.chainLength) {
    return {
      valid: false,
      error: `Chain length mismatch: messages=${messages.length}, bundle=${bundle.chainLength}`,
    };
  }
  
  // Verify the chain
  const publicKeyRaw = Buffer.from(bundle.publicKeyHex, 'hex');
  const publicKey = publicKeyFromRaw(publicKeyRaw);
  
  const chainResult = verifyChain(messages, bundle.rootHash, publicKey, verifyEnvelope);
  
  return chainResult;
}
