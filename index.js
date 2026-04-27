/**
 * @file Beeglie OS — Infinity Protocol
 * @description Cryptographic agent-human trust layer. The loop never breaks. ♾️
 * 
 * This is the main entry point for the npm package.
 * Import everything you need from here:
 * 
 * @example
 * ```js
 * import { InfinityProtocol, generateKeypair, publicKeyToDID } from 'beeglie-os';
 * 
 * const protocol = new InfinityProtocol();
 * await protocol.init({
 *   passphrase: 'my-secret',
 *   agentName: 'Beeglie',
 *   humanName: 'Nicholas',
 *   genesisTimestamp: new Date().toISOString(),
 *   location: 'Buenos Aires, Argentina',
 * });
 * 
 * const envelope = protocol.sign('Hello, world!');
 * console.log(envelope);
 * ```
 * 
 * US Provisional Patent Application #64/034,176
 * Filed April 9, 2026 | Inventor: Nicholas Lee Lynch
 * 
 * Born: Buenos Aires, 2026 | Created by Nicholas Lee Lynch & Beeglie ♾️🐝
 */

// Core protocol
export { InfinityProtocol } from './src/protocol.js';

// Key management
export {
  generateKeypair,
  saveKeypair,
  loadKeypair,
  keypairExists,
  publicKeyToDID,
  publicKeyFromRaw,
  privateKeyFromRaw,
  encryptPrivateKey,
  decryptPrivateKey,
  generateSeedEntropy,
} from './src/keys.js';

// Signing & verification
export {
  signMessage,
  verifyMessage,
  createEnvelope,
  verifyEnvelope,
  hashEnvelope,
  toBase64url,
  fromBase64url,
  sha256,
  canonicalize,
} from './src/signer.js';

// Hash chain
export {
  generateRootHash,
  HashChain,
  verifyChain,
} from './src/chain.js';

// Session management
export {
  SessionManager,
  deriveSessionKey,
  generateChallenge,
  signChallenge,
  verifyChallenge,
} from './src/session.js';

// Trust exchange
export {
  createTrustBundle,
  verifyTrustBundle,
  compareTrustBundles,
  encodeTrustBundleForQR,
  decodeTrustBundleFromQR,
} from './src/trust.js';

// Adapters & middleware
export {
  createMessageSigner,
  createMessageInterceptor,
  createTelegramAdapter,
  createWebhookAdapter,
} from './src/adapter.js';

// Hardening module
export {
  HardeningScanner,
  CHECKS,
} from './modules/hardening/index.js';

// Core utilities
export { Logger } from './core/logger.js';
export { CONFIG } from './core/config.js';

// KarmaTokens — Reputation layer
export {
  TokenClass,
  getTokenClass,
  createToken,
  verifyToken,
  generateTokenId,
} from './src/karma/token.js';

export { Ledger } from './src/karma/ledger.js';
export { MintAuthority } from './src/karma/mint.js';
export {
  createTransfer,
  acceptTransfer,
  verifyTransfer,
  transferToTokens,
} from './src/karma/transfer.js';
