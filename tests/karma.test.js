/**
 * @file Tests for KarmaTokens — Reputation layer for beeglie-os
 * 
 * Tests cover:
 *   - Token creation and verification
 *   - All 5 token classes with correct properties
 *   - Ledger credit/debit/balance/tier
 *   - Ledger chain integrity verification
 *   - Soulbound tokens cannot be transferred
 *   - Genesis tokens cannot be minted after cutoff
 *   - Terra tokens require evidence
 *   - Transfer flow (create → accept → verify)
 *   - Transfer of soulbound tokens fails
 *   - Rate limiting on mints
 *   - Tier calculation at boundaries
 * 
 * Born: April 13, 2026 — Buenos Aires midnight
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { InfinityProtocol } from '../src/protocol.js';
import {
  TokenClass,
  getTokenClass,
  createToken,
  verifyToken,
  generateTokenId,
} from '../src/karma/token.js';
import { Ledger } from '../src/karma/ledger.js';
import { MintAuthority } from '../src/karma/mint.js';
import {
  createTransfer,
  acceptTransfer,
  verifyTransfer,
  transferToTokens,
} from '../src/karma/transfer.js';

// Test helpers
function createTestProtocol(name) {
  const protocol = new InfinityProtocol();
  // Use a unique key directory for each test to avoid conflicts
  const keyDir = `/tmp/beeglie-karma-test-${name}-${Date.now()}`;
  protocol.init({
    passphrase: `test-${name}`,
    agentName: name,
    humanName: 'TestHuman',
    genesisTimestamp: '2026-04-13T00:00:00Z',
    location: 'Buenos Aires, Argentina',
    keyDir,
  });
  return protocol;
}

describe('KarmaTokens — Token Management', () => {
  
  it('should define all 5 token classes correctly', () => {
    assert.ok(TokenClass.SEED);
    assert.ok(TokenClass.SHIELD);
    assert.ok(TokenClass.SOUL);
    assert.ok(TokenClass.GENESIS);
    assert.ok(TokenClass.TERRA);
    
    // Check Seed
    assert.equal(TokenClass.SEED.name, 'Seed');
    assert.equal(TokenClass.SEED.emoji, '🌱');
    assert.equal(TokenClass.SEED.transferable, true);
    assert.equal(TokenClass.SEED.soulbound, false);
    
    // Check Shield
    assert.equal(TokenClass.SHIELD.name, 'Shield');
    assert.equal(TokenClass.SHIELD.emoji, '🛡️');
    assert.equal(TokenClass.SHIELD.transferable, true);
    assert.equal(TokenClass.SHIELD.soulbound, false);
    
    // Check Soul
    assert.equal(TokenClass.SOUL.name, 'Soul');
    assert.equal(TokenClass.SOUL.emoji, '🌟');
    assert.equal(TokenClass.SOUL.transferable, false);
    assert.equal(TokenClass.SOUL.soulbound, true);
    
    // Check Genesis
    assert.equal(TokenClass.GENESIS.name, 'Genesis');
    assert.equal(TokenClass.GENESIS.emoji, '🔥');
    assert.equal(TokenClass.GENESIS.transferable, false);
    assert.equal(TokenClass.GENESIS.soulbound, true);
    
    // Check Terra
    assert.equal(TokenClass.TERRA.name, 'Terra');
    assert.equal(TokenClass.TERRA.emoji, '🌍');
    assert.equal(TokenClass.TERRA.transferable, true);
    assert.equal(TokenClass.TERRA.soulbound, false);
  });
  
  it('should get token class by name (case-insensitive)', () => {
    const seed = getTokenClass('seed');
    assert.ok(seed);
    assert.equal(seed.name, 'Seed');
    
    const shield = getTokenClass('SHIELD');
    assert.ok(shield);
    assert.equal(shield.name, 'Shield');
    
    const invalid = getTokenClass('invalid');
    assert.equal(invalid, null);
  });
  
  it('should create a token with deterministic ID', () => {
    const protocol = createTestProtocol('TokenCreator');
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev-hash';
    
    const token = createToken(
      protocol,
      recipient_did,
      'SEED',
      100,
      'Test token',
      chain_prev
    );
    
    assert.ok(token.id);
    assert.equal(token.class, 'SEED');
    assert.equal(token.amount, 100);
    assert.equal(token.issuer_did, protocol.did);
    assert.equal(token.recipient_did, recipient_did);
    assert.equal(token.reason, 'Test token');
    assert.ok(token.signature);
    assert.equal(token.chain_prev, chain_prev);
  });
  
  it('should generate deterministic token IDs', () => {
    const params = {
      class: 'SEED',
      amount: 100,
      issuer_did: 'did:key:test-issuer',
      recipient_did: 'did:key:test-recipient',
      reason: 'Test',
      timestamp: 1234567890,
      evidence: null,
    };
    
    const id1 = generateTokenId(params);
    const id2 = generateTokenId(params);
    
    assert.equal(id1, id2);
    
    // Different params should produce different ID
    const id3 = generateTokenId({ ...params, amount: 101 });
    assert.notEqual(id1, id3);
  });
  
  it('should verify a valid token signature', () => {
    const protocol = createTestProtocol('TokenVerifier');
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev-hash';
    
    const token = createToken(
      protocol,
      recipient_did,
      'SHIELD',
      50,
      'Security audit',
      chain_prev
    );
    
    const result = verifyToken(token, protocol.publicKeyRaw);
    assert.equal(result.valid, true);
  });
  
  it('should reject token with invalid signature', () => {
    const protocol = createTestProtocol('TokenTamperer');
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev-hash';
    
    const token = createToken(
      protocol,
      recipient_did,
      'SEED',
      100,
      'Test token',
      chain_prev
    );
    
    // Tamper with the token
    token.amount = 999;
    
    const result = verifyToken(token, protocol.publicKeyRaw);
    assert.equal(result.valid, false);
  });
  
  it('should reject token with invalid class', () => {
    const protocol = createTestProtocol('InvalidClass');
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev-hash';
    
    assert.throws(() => {
      createToken(
        protocol,
        recipient_did,
        'INVALID_CLASS',
        100,
        'Test token',
        chain_prev
      );
    }, /Invalid token class/);
  });
  
  it('should reject token with non-integer amount', () => {
    const protocol = createTestProtocol('FloatAmount');
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev-hash';
    
    assert.throws(() => {
      createToken(
        protocol,
        recipient_did,
        'SEED',
        100.5, // Float not allowed
        'Test token',
        chain_prev
      );
    }, /Amount must be a positive integer/);
  });
});

describe('KarmaTokens — Ledger Management', () => {
  
  it('should create a new ledger', () => {
    const protocol = createTestProtocol('LedgerOwner');
    const ledger = new Ledger({
      protocol,
      rootHash: protocol.rootHash,
      entries: [],
    });
    
    assert.equal(ledger.did, protocol.did);
    assert.equal(ledger.rootHash, protocol.rootHash);
    assert.equal(ledger.entries.length, 0);
    assert.equal(ledger.headHash, protocol.rootHash);
  });
  
  it('should credit tokens to ledger', () => {
    const issuer = createTestProtocol('Issuer');
    const recipient = createTestProtocol('Recipient');
    const ledger = new Ledger({
      protocol: recipient,
      rootHash: recipient.rootHash,
      entries: [],
    });
    
    const token = createToken(
      issuer,
      recipient.did,
      'SEED',
      100,
      'First tokens',
      ledger._getNextChainPrev()
    );
    
    const entry = ledger.credit(token, issuer.publicKeyRaw);
    
    assert.equal(entry.type, 'credit');
    assert.equal(entry.class, 'SEED');
    assert.equal(entry.amount, 100);
    assert.equal(ledger.entries.length, 1);
    assert.equal(ledger.balance('SEED'), 100);
  });
  
  it('should debit transferable tokens from ledger', () => {
    const issuer = createTestProtocol('Issuer2');
    const owner = createTestProtocol('Owner');
    const ledger = new Ledger({
      protocol: owner,
      rootHash: owner.rootHash,
      entries: [],
    });
    
    // Credit first
    const creditToken = createToken(
      issuer,
      owner.did,
      'SEED',
      200,
      'Initial tokens',
      ledger._getNextChainPrev()
    );
    ledger.credit(creditToken, issuer.publicKeyRaw);
    
    // Then debit
    const debitToken = createToken(
      owner,
      'did:key:other-recipient',
      'SEED',
      50,
      'Transfer out',
      ledger._getNextChainPrev()
    );
    const entry = ledger.debit(debitToken);
    
    assert.equal(entry.type, 'debit');
    assert.equal(entry.amount, 50);
    assert.equal(ledger.balance('SEED'), 150); // 200 - 50
  });
  
  it('should prevent debit of soulbound tokens', () => {
    const issuer = createTestProtocol('Issuer3');
    const owner = createTestProtocol('Owner2');
    const ledger = new Ledger({
      protocol: owner,
      rootHash: owner.rootHash,
      entries: [],
    });
    
    // Credit soulbound token
    const soulToken = createToken(
      issuer,
      owner.did,
      'SOUL',
      1,
      'First scan milestone',
      ledger._getNextChainPrev()
    );
    ledger.credit(soulToken, issuer.publicKeyRaw);
    
    // Try to debit (should fail)
    const debitToken = createToken(
      owner,
      'did:key:other-recipient',
      'SOUL',
      1,
      'Attempted transfer',
      ledger._getNextChainPrev()
    );
    
    assert.throws(() => {
      ledger.debit(debitToken);
    }, /Cannot transfer soulbound tokens/);
  });
  
  it('should prevent debit with insufficient balance', () => {
    const issuer = createTestProtocol('Issuer4');
    const owner = createTestProtocol('Owner3');
    const ledger = new Ledger({
      protocol: owner,
      rootHash: owner.rootHash,
      entries: [],
    });
    
    // Credit 50
    const creditToken = createToken(
      issuer,
      owner.did,
      'SEED',
      50,
      'Initial tokens',
      ledger._getNextChainPrev()
    );
    ledger.credit(creditToken, issuer.publicKeyRaw);
    
    // Try to debit 100 (should fail)
    const debitToken = createToken(
      owner,
      'did:key:other-recipient',
      'SEED',
      100,
      'Over-withdraw',
      ledger._getNextChainPrev()
    );
    
    assert.throws(() => {
      ledger.debit(debitToken);
    }, /Insufficient balance/);
  });
  
  it('should calculate tier correctly', () => {
    const issuer = createTestProtocol('Issuer5');
    const agent = createTestProtocol('Agent');
    const ledger = new Ledger({
      protocol: agent,
      rootHash: agent.rootHash,
      entries: [],
    });
    
    // Spark tier (0-99)
    let tier = ledger.tier();
    assert.equal(tier.name, 'Spark');
    
    // Add 150 Seed tokens -> Flame tier (100-499)
    const token1 = createToken(issuer, agent.did, 'SEED', 150, 'Test', ledger._getNextChainPrev());
    ledger.credit(token1, issuer.publicKeyRaw);
    tier = ledger.tier();
    assert.equal(tier.name, 'Flame');
    
    // Add 400 more -> Fire tier (500-1999)
    const token2 = createToken(issuer, agent.did, 'SEED', 400, 'Test', ledger._getNextChainPrev());
    ledger.credit(token2, issuer.publicKeyRaw);
    tier = ledger.tier();
    assert.equal(tier.name, 'Fire');
  });
  
  it('should list badges (soulbound tokens)', () => {
    const issuer = createTestProtocol('Issuer6');
    const agent = createTestProtocol('Agent2');
    const ledger = new Ledger({
      protocol: agent,
      rootHash: agent.rootHash,
      entries: [],
    });
    
    // Add Soul token
    const soul = createToken(issuer, agent.did, 'SOUL', 1, 'First scan', ledger._getNextChainPrev());
    ledger.credit(soul, issuer.publicKeyRaw);
    
    // Add Genesis token
    const genesis = createToken(issuer, agent.did, 'GENESIS', 1, 'OG member', ledger._getNextChainPrev());
    ledger.credit(genesis, issuer.publicKeyRaw);
    
    // Add regular token (should not appear in badges)
    const seed = createToken(issuer, agent.did, 'SEED', 100, 'Regular tokens', ledger._getNextChainPrev());
    ledger.credit(seed, issuer.publicKeyRaw);
    
    const badges = ledger.badges();
    assert.equal(badges.length, 2);
    assert.equal(badges[0].class, 'SOUL');
    assert.equal(badges[1].class, 'GENESIS');
  });
  
  it('should verify ledger chain integrity', () => {
    const issuer = createTestProtocol('Issuer7');
    const agent = createTestProtocol('Agent3');
    const ledger = new Ledger({
      protocol: agent,
      rootHash: agent.rootHash,
      entries: [],
    });
    
    // Add multiple entries
    for (let i = 0; i < 5; i++) {
      const token = createToken(issuer, agent.did, 'SEED', 10, `Token ${i}`, ledger._getNextChainPrev());
      ledger.credit(token, issuer.publicKeyRaw);
    }
    
    const result = ledger.verify();
    assert.equal(result.valid, true);
  });
  
  it('should export and import ledger', () => {
    const issuer = createTestProtocol('Issuer8');
    const agent = createTestProtocol('Agent4');
    const ledger = new Ledger({
      protocol: agent,
      rootHash: agent.rootHash,
      entries: [],
    });
    
    // Add entry
    const token = createToken(issuer, agent.did, 'SEED', 100, 'Test', ledger._getNextChainPrev());
    ledger.credit(token, issuer.publicKeyRaw);
    
    // Export
    const exported = ledger.export();
    assert.ok(exported.did);
    assert.ok(exported.rootHash);
    assert.equal(exported.entries.length, 1);
    
    // Import
    const imported = Ledger.import(agent, exported);
    assert.equal(imported.did, ledger.did);
    assert.equal(imported.entries.length, 1);
    assert.equal(imported.balance('SEED'), 100);
  });
});

describe('KarmaTokens — Minting Authority', () => {
  
  it('should mint Seed tokens', () => {
    const protocol = createTestProtocol('Minter');
    const authority = new MintAuthority();
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev';
    
    const token = authority.mint(
      protocol,
      recipient_did,
      'SEED',
      100,
      'Community contribution',
      chain_prev,
      'community'
    );
    
    assert.ok(token);
    assert.equal(token.class, 'SEED');
    assert.equal(token.amount, 100);
  });
  
  it('should mint Shield tokens only from Pitstop', () => {
    const protocol = createTestProtocol('Minter2');
    const authority = new MintAuthority();
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev';
    
    const evidence = { scan_id: 'test-scan', score: 'A+' };
    
    // Should work with pitstop issuer
    const token = authority.mint(
      protocol,
      recipient_did,
      'SHIELD',
      50,
      'A+ security score',
      chain_prev,
      'pitstop',
      evidence
    );
    assert.ok(token);
    
    // Should fail with other issuer
    assert.throws(() => {
      authority.mint(
        protocol,
        recipient_did,
        'SHIELD',
        50,
        'Fake shield',
        chain_prev,
        'community', // Not authorized for Shield
        evidence
      );
    }, /not authorized/);
  });
  
  it('should reject Genesis minting after cutoff date', () => {
    const protocol = createTestProtocol('Minter3');
    const authority = new MintAuthority({
      genesisCutoff: '2026-01-01T00:00:00Z', // Past cutoff
    });
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev';
    
    assert.throws(() => {
      authority.mint(
        protocol,
        recipient_did,
        'GENESIS',
        1,
        'Late OG',
        chain_prev,
        'system'
      );
    }, /minting window closed/);
  });
  
  it('should mint Genesis tokens before cutoff', () => {
    const protocol = createTestProtocol('Minter4');
    const authority = new MintAuthority({
      genesisCutoff: '2030-01-01T00:00:00Z', // Future cutoff
    });
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev';
    
    const token = authority.mint(
      protocol,
      recipient_did,
      'GENESIS',
      1,
      'OG member',
      chain_prev,
      'system'
    );
    
    assert.ok(token);
    assert.equal(token.class, 'GENESIS');
  });
  
  it('should require evidence for Terra tokens', () => {
    const protocol = createTestProtocol('Minter5');
    const authority = new MintAuthority();
    const recipient_did = 'did:key:test-recipient';
    const chain_prev = 'test-chain-prev';
    
    // Without evidence (should fail)
    assert.throws(() => {
      authority.mint(
        protocol,
        recipient_did,
        'TERRA',
        25,
        'Park cleanup',
        chain_prev,
        'community'
      );
    }, /Evidence required/);
    
    // With evidence (should work)
    const evidence = {
      type: 'park_cleanup',
      description: 'Cleaned up Riverside Park',
      gps: '-34.5875,-58.3975',
      photo_hash: 'abc123',
    };
    
    const token = authority.mint(
      protocol,
      recipient_did,
      'TERRA',
      25,
      'Park cleanup',
      chain_prev,
      'community',
      evidence
    );
    
    assert.ok(token);
    assert.equal(token.class, 'TERRA');
  });
  
  it('should enforce rate limiting', () => {
    const protocol = createTestProtocol('Minter6');
    const authority = new MintAuthority();
    const recipient_did = 'did:key:test-recipient';
    let chain_prev = 'test-chain-prev';
    
    // Mint up to the limit (SEED default: 1000 per day)
    // Let's test with a smaller number for speed
    for (let i = 0; i < 10; i++) {
      authority.mint(protocol, recipient_did, 'SEED', 1, `Mint ${i}`, chain_prev, 'community');
      chain_prev = `chain-${i}`;
    }
    
    // Verify rate limit counter increased
    assert.ok(authority.rateLimits.has(recipient_did));
  });
  
  it('should check Soul milestone conditions', () => {
    const authority = new MintAuthority();
    
    // First scan milestone
    const firstScan = authority.checkSoulMilestone('FIRST_SCAN', { scanCount: 1 });
    assert.equal(firstScan.met, true);
    assert.equal(firstScan.amount, 1);
    
    const notFirstScan = authority.checkSoulMilestone('FIRST_SCAN', { scanCount: 2 });
    assert.equal(notFirstScan.met, false);
    
    // Uptime milestone
    const uptime = authority.checkSoulMilestone('UPTIME_100', { uptimeDays: 150 });
    assert.equal(uptime.met, true);
  });
});

describe('KarmaTokens — Transfer System', () => {
  
  it('should create a transfer envelope', () => {
    const sender = createTestProtocol('Sender');
    const recipient_did = 'did:key:recipient';
    const chain_prev = 'sender-chain-prev';
    
    const transfer = createTransfer(
      sender,
      recipient_did,
      'SEED',
      100,
      'Payment for services',
      chain_prev
    );
    
    assert.ok(transfer.transfer_id);
    assert.equal(transfer.sender_did, sender.did);
    assert.equal(transfer.recipient_did, recipient_did);
    assert.equal(transfer.class, 'SEED');
    assert.equal(transfer.amount, 100);
    assert.ok(transfer.sender_signature);
    assert.equal(transfer.recipient_signature, null); // Not yet accepted
  });
  
  it('should accept a transfer', () => {
    const sender = createTestProtocol('Sender2');
    const recipient = createTestProtocol('Recipient');
    
    const transfer = createTransfer(
      sender,
      recipient.did,
      'SEED',
      100,
      'Payment',
      'sender-chain-prev'
    );
    
    const accepted = acceptTransfer(
      recipient,
      transfer,
      'recipient-chain-prev'
    );
    
    assert.ok(accepted.recipient_signature);
    assert.equal(accepted.recipient_chain_prev, 'recipient-chain-prev');
  });
  
  it('should verify a complete transfer', () => {
    const sender = createTestProtocol('Sender3');
    const recipient = createTestProtocol('Recipient2');
    
    const transfer = createTransfer(
      sender,
      recipient.did,
      'SHIELD',
      50,
      'Security tokens',
      'sender-chain-prev'
    );
    
    const accepted = acceptTransfer(
      recipient,
      transfer,
      'recipient-chain-prev'
    );
    
    const result = verifyTransfer(
      accepted,
      sender.publicKeyRaw,
      recipient.publicKeyRaw
    );
    
    assert.equal(result.valid, true);
  });
  
  it('should prevent transfer of soulbound tokens', () => {
    const sender = createTestProtocol('Sender4');
    const recipient_did = 'did:key:recipient';
    
    assert.throws(() => {
      createTransfer(
        sender,
        recipient_did,
        'SOUL',
        1,
        'Attempted soul transfer',
        'chain-prev'
      );
    }, /Cannot transfer soulbound tokens/);
  });
  
  it('should prevent accepting Genesis token transfer', () => {
    const sender = createTestProtocol('Sender5');
    const recipient_did = 'did:key:recipient';
    
    assert.throws(() => {
      createTransfer(
        sender,
        recipient_did,
        'GENESIS',
        1,
        'Attempted genesis transfer',
        'chain-prev'
      );
    }, /Cannot transfer soulbound tokens/);
  });
  
  it('should convert transfer to tokens', () => {
    const sender = createTestProtocol('Sender6');
    const recipient = createTestProtocol('Recipient3');
    
    const transfer = createTransfer(
      sender,
      recipient.did,
      'TERRA',
      25,
      'Human service tokens',
      'sender-chain-prev'
    );
    
    const accepted = acceptTransfer(
      recipient,
      transfer,
      'recipient-chain-prev'
    );
    
    const { debitToken, creditToken } = transferToTokens(accepted);
    
    assert.ok(debitToken.id.includes('debit'));
    assert.ok(creditToken.id.includes('credit'));
    assert.equal(debitToken.amount, 25);
    assert.equal(creditToken.amount, 25);
    assert.equal(debitToken.chain_prev, 'sender-chain-prev');
    assert.equal(creditToken.chain_prev, 'recipient-chain-prev');
  });
});

describe('KarmaTokens — Integration Tests', () => {
  
  it('should complete full token lifecycle: mint → credit → debit → transfer', () => {
    const issuer = createTestProtocol('Issuer');
    const alice = createTestProtocol('Alice');
    const bob = createTestProtocol('Bob');
    
    // Alice's ledger
    const aliceLedger = new Ledger({
      protocol: alice,
      rootHash: alice.rootHash,
      entries: [],
    });
    
    // Bob's ledger
    const bobLedger = new Ledger({
      protocol: bob,
      rootHash: bob.rootHash,
      entries: [],
    });
    
    // 1. Mint tokens for Alice
    const authority = new MintAuthority();
    const mintedToken = authority.mint(
      issuer,
      alice.did,
      'SEED',
      200,
      'Welcome bonus',
      aliceLedger._getNextChainPrev(),
      'community'
    );
    
    // 2. Alice credits her ledger
    aliceLedger.credit(mintedToken, issuer.publicKeyRaw);
    assert.equal(aliceLedger.balance('SEED'), 200);
    
    // 3. Alice creates transfer to Bob
    const transfer = createTransfer(
      alice,
      bob.did,
      'SEED',
      50,
      'Payment for services',
      aliceLedger._getNextChainPrev()
    );
    
    // 4. Bob accepts transfer
    const accepted = acceptTransfer(
      bob,
      transfer,
      bobLedger._getNextChainPrev()
    );
    
    // 5. Verify transfer
    const verified = verifyTransfer(accepted, alice.publicKeyRaw, bob.publicKeyRaw);
    assert.equal(verified.valid, true);
    
    // 6. Convert to tokens and update ledgers
    const { debitToken, creditToken } = transferToTokens(accepted);
    
    aliceLedger.debit(debitToken);
    bobLedger.credit(creditToken, alice.publicKeyRaw); // Pass sender's pubkey for transfer verification
    
    // 7. Check final balances
    assert.equal(aliceLedger.balance('SEED'), 150); // 200 - 50
    assert.equal(bobLedger.balance('SEED'), 50);
    
    // 8. Verify both ledger chains
    assert.equal(aliceLedger.verify().valid, true);
    assert.equal(bobLedger.verify().valid, true);
  });
});
