/**
 * @file Adapter tests
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { InfinityProtocol } from '../src/protocol.js';
import {
  createMessageSigner,
  createTelegramAdapter,
  createWebhookAdapter,
} from '../src/adapter.js';

// Use temp directories for tests to avoid conflicts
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

describe('Adapters', () => {
  describe('Message Signer', () => {
    it('should create a message signer from protocol', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const signer = createMessageSigner(protocol);
      
      assert.ok(signer.sign);
      assert.ok(signer.verify);
      cleanupKeyDir(keyDir);
    });
    
    it('should sign and verify messages', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const signer = createMessageSigner(protocol);
      
      const envelope = signer.sign('Hello, world!');
      assert.ok(envelope);
      assert.equal(envelope.message, 'Hello, world!');
      
      const result = signer.verify(envelope);
      assert.equal(result.valid, true);
      cleanupKeyDir(keyDir);
    });
  });
  
  describe('Telegram Adapter', () => {
    it('should format a signed message for Telegram', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const adapter = createTelegramAdapter(protocol);
      
      const formatted = adapter.formatMessage('Hello from Telegram!');
      
      assert.ok(formatted.text);
      assert.ok(formatted.text.includes('Hello from Telegram!'));
      assert.ok(formatted.text.includes('Signed message #0'));
      assert.equal(formatted.parse_mode, 'Markdown');
      assert.ok(formatted.envelope);
      cleanupKeyDir(keyDir);
    });
    
    it('should format without signature metadata', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const adapter = createTelegramAdapter(protocol, { includeSignature: false });
      
      const formatted = adapter.formatMessage('Clean message');
      
      assert.equal(formatted.text, 'Clean message');
      assert.ok(formatted.envelope);
      cleanupKeyDir(keyDir);
    });
    
    it('should parse and verify a Telegram message', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const adapter = createTelegramAdapter(protocol);
      
      const formatted = adapter.formatMessage('Test message');
      const parsed = adapter.parseMessage(formatted.envelope, protocol.publicKeyRaw);
      
      assert.equal(parsed.valid, true);
      assert.equal(parsed.message, 'Test message');
      cleanupKeyDir(keyDir);
    });
  });
  
  describe('Webhook Adapter', () => {
    it('should sign an HTTP request payload', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const adapter = createWebhookAdapter(protocol);
      
      const payload = { action: 'test', data: 'example' };
      const signed = adapter.signRequest(payload, { url: '/api/webhook' });
      
      assert.ok(signed.payload);
      assert.ok(signed.signature);
      assert.ok(signed.envelope);
      assert.equal(signed.payload.action, 'test');
      cleanupKeyDir(keyDir);
    });
    
    it('should verify a signed HTTP request', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const adapter = createWebhookAdapter(protocol);
      
      const payload = { action: 'test', data: 'example' };
      const signed = adapter.signRequest(payload);
      
      const result = adapter.verifyRequest(signed, protocol.publicKeyRaw);
      
      assert.equal(result.valid, true);
      assert.deepEqual(result.payload, payload);
      cleanupKeyDir(keyDir);
    });
    
    it('should reject unsigned requests', () => {
      const keyDir = makeTempKeyDir();
      const protocol = new InfinityProtocol();
      protocol.init({
        passphrase: 'test',
        agentName: 'Agent',
        humanName: 'Human',
        genesisTimestamp: '2026-01-01T00:00:00Z',
        location: 'Location',
        keyDir,
      });
      
      const adapter = createWebhookAdapter(protocol);
      
      const unsigned = { payload: { action: 'test' } };
      const result = adapter.verifyRequest(unsigned, protocol.publicKeyRaw);
      
      assert.equal(result.valid, false);
      assert.ok(result.error.includes('Missing envelope'));
      cleanupKeyDir(keyDir);
    });
  });
});
