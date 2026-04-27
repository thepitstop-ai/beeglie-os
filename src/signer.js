/**
 * @module signer
 * @description Ed25519 message signing and verification for Beeglie OS.
 * 
 * Signs messages with compact base64url encoding and produces
 * Infinity Protocol message envelopes with chain metadata.
 * 
 * Born: April 9, 2026 — Buenos Aires
 */

import { sign, verify, createHash } from 'node:crypto';

/**
 * Encode a buffer as base64url (URL-safe, no padding).
 * @param {Buffer} buf
 * @returns {string}
 */
export function toBase64url(buf) {
  return buf.toString('base64url');
}

/**
 * Decode a base64url string to a Buffer.
 * @param {string} str
 * @returns {Buffer}
 */
export function fromBase64url(str) {
  return Buffer.from(str, 'base64url');
}

/**
 * Compute SHA-256 hash of a string, returned as base64url.
 * @param {string} data
 * @returns {string} base64url-encoded SHA-256 hash
 */
export function sha256(data) {
  return createHash('sha256').update(data, 'utf8').digest('base64url');
}

/**
 * Sign a message string with an Ed25519 private key.
 * 
 * @param {string} message - The message to sign
 * @param {import('node:crypto').KeyObject} privateKey - Ed25519 private key
 * @returns {string} Base64url-encoded Ed25519 signature (64 bytes → ~86 chars)
 */
export function signMessage(message, privateKey) {
  const signature = sign(null, Buffer.from(message, 'utf8'), privateKey);
  return toBase64url(signature);
}

/**
 * Verify a message signature against an Ed25519 public key.
 * 
 * @param {string} message - The original message
 * @param {string} signatureB64 - Base64url-encoded signature
 * @param {import('node:crypto').KeyObject} publicKey - Ed25519 public key
 * @returns {boolean} True if the signature is valid
 */
export function verifyMessage(message, signatureB64, publicKey) {
  try {
    const signatureBuffer = fromBase64url(signatureB64);
    return verify(null, Buffer.from(message, 'utf8'), publicKey, signatureBuffer);
  } catch {
    return false;
  }
}

/**
 * Create the canonical string representation of a message envelope for signing.
 * The signature covers all fields except the signature itself, in deterministic order.
 * 
 * @param {Object} envelope - Message envelope (without signature field)
 * @returns {string} Canonical JSON string to be signed
 */
export function canonicalize(envelope) {
  const { signature, ...rest } = envelope;
  // Sort keys recursively for deterministic serialization
  return JSON.stringify(rest, Object.keys(rest).sort());
}

/**
 * Create a signed message envelope.
 * 
 * @param {Object} params
 * @param {string} params.message - Message content
 * @param {import('node:crypto').KeyObject} params.privateKey - Signing key
 * @param {string} params.senderDid - Sender's DID:key identifier
 * @param {number} params.seq - Sequence number in the hash chain
 * @param {string} params.prevHash - Hash of the previous message (base64url)
 * @returns {Object} Signed message envelope
 */
export function createEnvelope({ message, privateKey, senderDid, seq, prevHash }) {
  const envelope = {
    message,
    timestamp: new Date().toISOString(),
    sender_did: senderDid,
    seq,
    prev_hash: prevHash,
  };
  
  // Sign the canonical representation
  const canonical = canonicalize(envelope);
  envelope.signature = signMessage(canonical, privateKey);
  
  return envelope;
}

/**
 * Verify a signed message envelope.
 * Checks both the Ed25519 signature and structural integrity.
 * 
 * @param {Object} envelope - The signed message envelope
 * @param {import('node:crypto').KeyObject} publicKey - Signer's public key
 * @returns {{ valid: boolean, error?: string }} Verification result
 */
export function verifyEnvelope(envelope, publicKey) {
  // Check required fields
  const required = ['message', 'timestamp', 'sender_did', 'seq', 'prev_hash', 'signature'];
  for (const field of required) {
    if (envelope[field] === undefined || envelope[field] === null) {
      return { valid: false, error: `Missing required field: ${field}` };
    }
  }
  
  // Verify the signature
  const canonical = canonicalize(envelope);
  const valid = verifyMessage(canonical, envelope.signature, publicKey);
  
  if (!valid) {
    return { valid: false, error: 'Invalid signature — message may be tampered or signed with a different key' };
  }
  
  return { valid: true };
}

/**
 * Compute the hash of a message envelope (used for chain linking).
 * Hashes the full envelope including signature.
 * 
 * @param {Object} envelope - Signed message envelope
 * @returns {string} Base64url-encoded SHA-256 hash
 */
export function hashEnvelope(envelope) {
  return sha256(JSON.stringify(envelope, Object.keys(envelope).sort()));
}
