/**
 * @file Trust bundle tests
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { InfinityProtocol } from '../src/protocol.js';
import {
  createTrustBundle,
  verifyTrustBundle,
  compareTrustBundles,
  encodeTrustBundleForQR,
  decodeTrustBundleFromQR,
} from '../src/trust.js';

function makeTempKeyDir() {
  return mkdtempSync(join(tmpdir(), 'beeglie-test-'));
}

function cleanupKeyDir(dir) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch (err) {
    // Ignore cleanup errors
  }
}

describe('Trust Bundles', () => {
  it('should create a trust bundle from an InfinityProtocol instance', () => {
    const keyDir = makeTempKeyDir();
    const protocol = new InfinityProtocol();
    protocol.init({
      keyDir,
      passphrase: 'test',
      agentName: 'TestAgent',
      humanName: 'TestHuman',
      genesisTimestamp: '2026-01-01T00:00:00Z',
      location: 'Test Location',
    });
    
    const bundle = createTrustBundle(protocol);
    
    assert.ok(bundle.version);
    assert.equal(bundle.did, protocol.did);
    assert.equal(bundle.publicKeyHex, protocol.publicKeyRaw.toString('hex'));
    assert.equal(bundle.rootHash, protocol.rootHash);
    assert.equal(bundle.chainLength, 0);
    assert.ok(bundle.exportedAt);
    cleanupKeyDir(keyDir);
  });
  
  it('should verify a valid trust bundle', () => {
    const keyDir = makeTempKeyDir();
    const protocol = new InfinityProtocol();
    protocol.init({
      keyDir,
      passphrase: 'test',
      agentName: 'TestAgent',
      humanName: 'TestHuman',
      genesisTimestamp: '2026-01-01T00:00:00Z',
      location: 'Test Location',
    });
    
    const bundle = createTrustBundle(protocol);
    const result = verifyTrustBundle(bundle);
    
    assert.equal(result.valid, true);
    cleanupKeyDir(keyDir);
  });
  
  it('should reject trust bundle with missing fields', () => {
    const incomplete = {
      version: '0.1.0',
      did: 'did:key:z6Mkh...',
      // Missing publicKeyHex, rootHash, etc.
    };
    
    const result = verifyTrustBundle(incomplete);
    assert.equal(result.valid, false);
    assert.ok(result.error.includes('Missing required field'));
  });
  
  it('should reject trust bundle with invalid public key', () => {
    const invalid = {
      version: '0.1.0',
      did: 'did:key:z6Mkh...',
      publicKeyHex: 'deadbeef', // Too short
      rootHash: 'abc123',
      chainHead: 'xyz789',
      chainLength: 0,
    };
    
    const result = verifyTrustBundle(invalid);
    assert.equal(result.valid, false);
    assert.ok(result.error.includes('Invalid public key'));
  });
  
  it('should compare identical trust bundles', () => {
    const keyDir = makeTempKeyDir();
    const protocol = new InfinityProtocol();
    protocol.init({
      keyDir,
      passphrase: 'test',
      agentName: 'TestAgent',
      humanName: 'TestHuman',
      genesisTimestamp: '2026-01-01T00:00:00Z',
      location: 'Test Location',
    });
    
    const bundle1 = createTrustBundle(protocol);
    const bundle2 = createTrustBundle(protocol);
    
    const result = compareTrustBundles(bundle1, bundle2);
    
    assert.equal(result.match, true);
    assert.equal(result.differences.length, 0);
    cleanupKeyDir(keyDir);
  });
  
  it('should detect DID mismatch', () => {
    const keyDir1 = makeTempKeyDir();
    const protocol1 = new InfinityProtocol();
    protocol1.init({
      keyDir: keyDir1,
      passphrase: 'test1',
      agentName: 'Agent1',
      humanName: 'Human1',
      genesisTimestamp: '2026-01-01T00:00:00Z',
      location: 'Location1',
    });
    
    const keyDir2 = makeTempKeyDir();
    const protocol2 = new InfinityProtocol();
    protocol2.init({
      keyDir: keyDir2,
      passphrase: 'test2',
      agentName: 'Agent2',
      humanName: 'Human2',
      genesisTimestamp: '2026-01-02T00:00:00Z',
      location: 'Location2',
    });
    
    const bundle1 = createTrustBundle(protocol1);
    const bundle2 = createTrustBundle(protocol2);
    
    const result = compareTrustBundles(bundle1, bundle2);
    
    assert.equal(result.match, false);
    assert.ok(result.differences.some(d => d.includes('DID mismatch')));
    assert.ok(result.differences.some(d => d.includes('ROOT HASH MISMATCH')));
    cleanupKeyDir(keyDir1);
    cleanupKeyDir(keyDir2);
  });
  
  it('should detect chain drift', () => {
    const keyDir = makeTempKeyDir();
    const protocol1 = new InfinityProtocol();
    protocol1.init({
      keyDir,
      passphrase: 'test',
      agentName: 'Agent',
      humanName: 'Human',
      genesisTimestamp: '2026-01-01T00:00:00Z',
      location: 'Location',
    });
    
    const bundle1 = createTrustBundle(protocol1);
    
    // Sign a message — changes chain state
    protocol1.sign('Test message');
    
    const bundle2 = createTrustBundle(protocol1);
    
    const result = compareTrustBundles(bundle1, bundle2);
    
    assert.equal(result.match, false);
    assert.ok(result.differences.some(d => d.includes('Chain head drift')));
    assert.ok(result.differences.some(d => d.includes('Chain length drift')));
    cleanupKeyDir(keyDir);
  });
  
  it('should encode and decode trust bundle for QR', () => {
    const keyDir = makeTempKeyDir();
    const protocol = new InfinityProtocol();
    protocol.init({
      keyDir,
      passphrase: 'test',
      agentName: 'Agent',
      humanName: 'Human',
      genesisTimestamp: '2026-01-01T00:00:00Z',
      location: 'Location',
    });
    
    const bundle = createTrustBundle(protocol);
    
    const qrData = encodeTrustBundleForQR(bundle);
    assert.ok(qrData);
    assert.ok(qrData.length < JSON.stringify(bundle).length); // Should be more compact
    
    const decoded = decodeTrustBundleFromQR(qrData);
    
    assert.equal(decoded.did, bundle.did);
    assert.equal(decoded.publicKeyHex, bundle.publicKeyHex);
    assert.equal(decoded.rootHash, bundle.rootHash);
    assert.equal(decoded.chainHead, bundle.chainHead);
    assert.equal(decoded.chainLength, bundle.chainLength);
    cleanupKeyDir(keyDir);
  });
});
