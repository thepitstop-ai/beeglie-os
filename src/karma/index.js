/**
 * @module karma
 * @description KarmaTokens — Post-quantum reputation tokens for beeglie-os.
 * 
 * Module entry point. Re-exports all karma functionality:
 * - Token creation and verification
 * - Per-agent ledgers with privacy-first design
 * - Minting authority with class-specific rules
 * - Dual-signed transfers between agents/humans
 * 
 * Born: April 13, 2026 — Buenos Aires midnight
 * "Earned, never bought. Privacy-first. Anti-targeting by design." — Beeglie
 */

// Token management
export { TokenClass, getTokenClass, createToken, verifyToken, generateTokenId } from './token.js';

// Ledger management
export { Ledger } from './ledger.js';

// Minting authority
export { MintAuthority } from './mint.js';

// Transfer system
export { createTransfer, acceptTransfer, verifyTransfer, transferToTokens } from './transfer.js';
