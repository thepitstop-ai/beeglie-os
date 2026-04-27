/**
 * @module keys
 * @description Ed25519 key management for Beeglie OS / Infinity Protocol.
 * 
 * Handles keypair generation, encrypted storage, loading, DID:key export,
 * and BIP-39-compatible entropy generation — all using Node.js built-in crypto.
 * 
 * Born: April 9, 2026 — Buenos Aires
 */

import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, scryptSync, createCipheriv, createDecipheriv } from 'node:crypto';
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';

/** Default key storage directory */
const DEFAULT_KEY_DIR = join(homedir(), '.beeglie-os', 'keys');

/**
 * Multicodec prefix for Ed25519 public keys (0xed01).
 * Used in DID:key encoding per the W3C DID:key method spec.
 */
const ED25519_MULTICODEC_PREFIX = Buffer.from([0xed, 0x01]);

/**
 * Base58btc alphabet for multibase encoding.
 */
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Encode a buffer as base58btc (used for DID:key).
 * @param {Buffer} buf - Bytes to encode
 * @returns {string} Base58btc-encoded string
 */
function base58btcEncode(buf) {
  let num = BigInt('0x' + buf.toString('hex'));
  if (num === 0n) return BASE58_ALPHABET[0];
  
  let result = '';
  while (num > 0n) {
    const remainder = Number(num % 58n);
    num = num / 58n;
    result = BASE58_ALPHABET[remainder] + result;
  }
  
  // Preserve leading zeros
  for (let i = 0; i < buf.length && buf[i] === 0; i++) {
    result = BASE58_ALPHABET[0] + result;
  }
  
  return result;
}

/**
 * Generate a new Ed25519 keypair.
 * 
 * @returns {{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject, publicKeyRaw: Buffer, privateKeyRaw: Buffer }}
 */
export function generateKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  
  // Extract raw key bytes for compact operations
  const publicKeyRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const privateKeyRaw = privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32);
  
  return { publicKey, privateKey, publicKeyRaw, privateKeyRaw };
}

/**
 * Encrypt a private key with a passphrase using scrypt + AES-256-GCM.
 * 
 * @param {Buffer} privateKeyRaw - 32-byte raw Ed25519 private key
 * @param {string} passphrase - Passphrase for encryption
 * @returns {{ salt: string, iv: string, tag: string, encrypted: string }} Hex-encoded components
 */
export function encryptPrivateKey(privateKeyRaw, passphrase) {
  const salt = randomBytes(32);
  const key = scryptSync(passphrase, salt, 32, { N: 2 ** 14, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
  const iv = randomBytes(12);
  
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(privateKeyRaw), cipher.final()]);
  const tag = cipher.getAuthTag();
  
  return {
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    encrypted: encrypted.toString('hex'),
  };
}

/**
 * Decrypt a private key with a passphrase.
 * 
 * @param {{ salt: string, iv: string, tag: string, encrypted: string }} encData - Encrypted key data
 * @param {string} passphrase - Passphrase used for encryption
 * @returns {Buffer} 32-byte raw Ed25519 private key
 * @throws {Error} If passphrase is wrong or data is tampered
 */
export function decryptPrivateKey(encData, passphrase) {
  const salt = Buffer.from(encData.salt, 'hex');
  const key = scryptSync(passphrase, salt, 32, { N: 2 ** 14, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
  const iv = Buffer.from(encData.iv, 'hex');
  const tag = Buffer.from(encData.tag, 'hex');
  const encrypted = Buffer.from(encData.encrypted, 'hex');
  
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  
  try {
    return Buffer.concat([decipher.update(encrypted), decipher.final()]);
  } catch (err) {
    throw new Error('Failed to decrypt private key — wrong passphrase or corrupted data');
  }
}

/**
 * Reconstruct a KeyObject from raw Ed25519 private key bytes.
 * 
 * @param {Buffer} rawKey - 32-byte raw private key
 * @returns {import('node:crypto').KeyObject} Private key object
 */
export function privateKeyFromRaw(rawKey) {
  // Ed25519 PKCS#8 DER wrapper for 32-byte raw key
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const der = Buffer.concat([pkcs8Prefix, rawKey]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

/**
 * Reconstruct a KeyObject from raw Ed25519 public key bytes.
 * 
 * @param {Buffer} rawKey - 32-byte raw public key
 * @returns {import('node:crypto').KeyObject} Public key object
 */
export function publicKeyFromRaw(rawKey) {
  // Ed25519 SPKI DER wrapper for 32-byte raw key
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const der = Buffer.concat([spkiPrefix, rawKey]);
  return createPublicKey({ key: der, format: 'der', type: 'spki' });
}

/**
 * Export a public key in DID:key format.
 * 
 * DID:key encodes the public key directly in the identifier using multicodec + multibase:
 *   did:key:z<base58btc(multicodec_prefix + raw_public_key)>
 * 
 * @param {Buffer} publicKeyRaw - 32-byte raw Ed25519 public key
 * @returns {string} DID:key identifier (e.g., "did:key:z6Mkh...")
 */
export function publicKeyToDID(publicKeyRaw) {
  const multicodecKey = Buffer.concat([ED25519_MULTICODEC_PREFIX, publicKeyRaw]);
  return `did:key:z${base58btcEncode(multicodecKey)}`;
}

/**
 * Generate BIP-39-compatible entropy (128-256 bits).
 * The actual mnemonic word mapping can be added later with the bip39 library;
 * for now we generate and store the raw entropy deterministically.
 * 
 * @param {number} [bits=256] - Entropy bits (128, 160, 192, 224, or 256)
 * @returns {Buffer} Random entropy bytes
 */
export function generateSeedEntropy(bits = 256) {
  if (![128, 160, 192, 224, 256].includes(bits)) {
    throw new Error(`Invalid entropy bits: ${bits}. Must be 128, 160, 192, 224, or 256.`);
  }
  return randomBytes(bits / 8);
}

/**
 * Save an encrypted keypair to disk.
 * 
 * @param {Object} params
 * @param {Buffer} params.publicKeyRaw - 32-byte raw public key
 * @param {Buffer} params.privateKeyRaw - 32-byte raw private key
 * @param {string} params.passphrase - Passphrase for private key encryption
 * @param {string} [params.keyDir] - Directory to store keys (default: ~/.beeglie-os/keys/)
 * @param {string} [params.label='identity'] - Key label/name
 * @returns {{ publicKeyPath: string, privateKeyPath: string, metadataPath: string }}
 */
export function saveKeypair({ publicKeyRaw, privateKeyRaw, passphrase, keyDir = DEFAULT_KEY_DIR, label = 'identity' }) {
  mkdirSync(keyDir, { recursive: true });
  
  const encData = encryptPrivateKey(privateKeyRaw, passphrase);
  const did = publicKeyToDID(publicKeyRaw);
  
  const privateKeyPath = join(keyDir, `${label}.key.enc.json`);
  const publicKeyPath = join(keyDir, `${label}.pub`);
  const metadataPath = join(keyDir, `${label}.meta.json`);
  
  writeFileSync(privateKeyPath, JSON.stringify(encData, null, 2), 'utf8');
  writeFileSync(publicKeyPath, publicKeyRaw.toString('hex'), 'utf8');
  writeFileSync(metadataPath, JSON.stringify({
    label,
    did,
    algorithm: 'ed25519',
    publicKeyHex: publicKeyRaw.toString('hex'),
    createdAt: new Date().toISOString(),
    version: '0.1.0',
  }, null, 2), 'utf8');
  
  return { publicKeyPath, privateKeyPath, metadataPath };
}

/**
 * Load a keypair from disk.
 * 
 * @param {Object} params
 * @param {string} params.passphrase - Passphrase to decrypt private key
 * @param {string} [params.keyDir] - Key storage directory
 * @param {string} [params.label='identity'] - Key label
 * @returns {{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject, publicKeyRaw: Buffer, privateKeyRaw: Buffer, did: string, metadata: Object }}
 */
export function loadKeypair({ passphrase, keyDir = DEFAULT_KEY_DIR, label = 'identity' }) {
  const privateKeyPath = join(keyDir, `${label}.key.enc.json`);
  const publicKeyPath = join(keyDir, `${label}.pub`);
  const metadataPath = join(keyDir, `${label}.meta.json`);
  
  if (!existsSync(privateKeyPath)) {
    throw new Error(`No keypair found at ${privateKeyPath}. Run 'beeglie-os init' first.`);
  }
  
  const encData = JSON.parse(readFileSync(privateKeyPath, 'utf8'));
  const publicKeyRaw = Buffer.from(readFileSync(publicKeyPath, 'utf8'), 'hex');
  const metadata = JSON.parse(readFileSync(metadataPath, 'utf8'));
  
  const privateKeyRaw = decryptPrivateKey(encData, passphrase);
  
  return {
    publicKey: publicKeyFromRaw(publicKeyRaw),
    privateKey: privateKeyFromRaw(privateKeyRaw),
    publicKeyRaw,
    privateKeyRaw,
    did: metadata.did,
    metadata,
  };
}

/**
 * Check if a keypair exists on disk.
 * 
 * @param {string} [keyDir] - Key storage directory
 * @param {string} [label='identity'] - Key label
 * @returns {boolean}
 */
export function keypairExists(keyDir = DEFAULT_KEY_DIR, label = 'identity') {
  return existsSync(join(keyDir, `${label}.key.enc.json`));
}
