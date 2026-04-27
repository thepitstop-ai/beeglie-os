/**
 * @module adapter
 * @description Message adapters and middleware for the Infinity Protocol.
 * 
 * Provides platform-specific wrappers for signing/verifying messages
 * across different communication channels:
 * - Generic message signer (works with any protocol instance)
 * - Telegram bot API adapter (formats for sendMessage)
 * - Generic webhook adapter (HTTP request signing/verification)
 * 
 * Make it trivial to integrate cryptographic signing into any chat platform,
 * API, or message bus.
 * 
 * Born: April 10, 2026 — Buenos Aires
 */

import { createEnvelope, verifyEnvelope } from './signer.js';
import { publicKeyFromRaw } from './keys.js';

/**
 * Create a message signer/verifier from an InfinityProtocol instance.
 * 
 * @param {import('./protocol.js').InfinityProtocol} protocol - Initialized protocol
 * @returns {{ sign: Function, verify: Function }} Message signer/verifier
 */
export function createMessageSigner(protocol) {
  if (!protocol.initialized) {
    throw new Error('Protocol not initialized — call init() first');
  }
  
  return {
    /**
     * Sign a message and return the envelope.
     * 
     * @param {string} message - Message content
     * @returns {Object} Signed envelope
     */
    sign(message) {
      return protocol.sign(message);
    },
    
    /**
     * Verify a signed envelope.
     * 
     * @param {Object} envelope - Signed envelope
     * @param {Buffer} [publicKeyRaw] - Public key (defaults to protocol's own key)
     * @returns {{ valid: boolean, error?: string }}
     */
    verify(envelope, publicKeyRaw = protocol.publicKeyRaw) {
      return protocol.verify(envelope, publicKeyRaw);
    },
  };
}

/**
 * Create a Telegram adapter for signed messages.
 * Formats signed envelopes for Telegram bot API sendMessage calls.
 * 
 * @param {import('./protocol.js').InfinityProtocol} protocol - Initialized protocol
 * @param {Object} [options] - Adapter options
 * @param {boolean} [options.includeSignature=true] - Include signature in message text
 * @param {boolean} [options.useMarkdown=true] - Format as Markdown
 * @returns {{ formatMessage: Function, parseMessage: Function }}
 */
export function createTelegramAdapter(protocol, options = {}) {
  const { includeSignature = true, useMarkdown = true } = options;
  
  if (!protocol.initialized) {
    throw new Error('Protocol not initialized — call init() first');
  }
  
  return {
    /**
     * Sign a message and format it for Telegram.
     * 
     * @param {string} message - Message content
     * @returns {{ text: string, parse_mode?: string, envelope: Object }}
     */
    formatMessage(message) {
      const envelope = protocol.sign(message);
      
      let text = message;
      
      if (includeSignature) {
        if (useMarkdown) {
          text += `\n\n_✍️ Signed message #${envelope.seq}_`;
          text += `\n_🔗 ${envelope.prev_hash.substring(0, 16)}..._`;
        } else {
          text += `\n\n✍️ Signed message #${envelope.seq}`;
          text += `\n🔗 ${envelope.prev_hash.substring(0, 16)}...`;
        }
      }
      
      return {
        text,
        ...(useMarkdown && { parse_mode: 'Markdown' }),
        envelope,
      };
    },
    
    /**
     * Parse and verify a received Telegram message.
     * (Expects envelope in metadata or separate field)
     * 
     * @param {Object} envelope - Signed envelope from sender
     * @param {Buffer} senderPublicKeyRaw - Sender's public key
     * @returns {{ valid: boolean, message: string, error?: string }}
     */
    parseMessage(envelope, senderPublicKeyRaw) {
      const result = protocol.verify(envelope, senderPublicKeyRaw);
      
      return {
        valid: result.valid,
        message: envelope.message,
        error: result.error,
      };
    },
  };
}

/**
 * Create a webhook adapter for HTTP request signing/verification.
 * Signs HTTP request bodies and verifies incoming signed requests.
 * 
 * @param {import('./protocol.js').InfinityProtocol} protocol - Initialized protocol
 * @returns {{ signRequest: Function, verifyRequest: Function }}
 */
export function createWebhookAdapter(protocol) {
  if (!protocol.initialized) {
    throw new Error('Protocol not initialized — call init() first');
  }
  
  return {
    /**
     * Sign an HTTP request payload.
     * 
     * @param {Object} payload - Request body (will be JSON-stringified)
     * @param {Object} [metadata={}] - Additional metadata (e.g., URL, method)
     * @returns {{ payload: Object, signature: string, envelope: Object }}
     */
    signRequest(payload, metadata = {}) {
      const message = JSON.stringify(payload, Object.keys(payload).sort());
      const envelope = protocol.sign(message);
      
      return {
        payload,
        metadata,
        signature: envelope.signature,
        envelope,
      };
    },
    
    /**
     * Verify a signed HTTP request.
     * 
     * @param {Object} signedRequest - Request with signature field
     * @param {Buffer} senderPublicKeyRaw - Sender's public key
     * @returns {{ valid: boolean, payload: Object, error?: string }}
     */
    verifyRequest(signedRequest, senderPublicKeyRaw) {
      const { envelope } = signedRequest;
      
      if (!envelope) {
        return { valid: false, error: 'Missing envelope in signed request' };
      }
      
      const result = protocol.verify(envelope, senderPublicKeyRaw);
      
      return {
        valid: result.valid,
        payload: JSON.parse(envelope.message),
        error: result.error,
      };
    },
  };
}

/**
 * Create a generic message interceptor middleware.
 * Automatically signs outgoing messages and verifies incoming ones.
 * 
 * @param {import('./protocol.js').InfinityProtocol} protocol - Initialized protocol
 * @param {Object} [options] - Middleware options
 * @param {Function} [options.onSign] - Callback after signing: (envelope) => void
 * @param {Function} [options.onVerify] - Callback after verification: (result) => void
 * @returns {{ outbound: Function, inbound: Function }}
 */
export function createMessageInterceptor(protocol, options = {}) {
  const { onSign, onVerify } = options;
  
  if (!protocol.initialized) {
    throw new Error('Protocol not initialized — call init() first');
  }
  
  return {
    /**
     * Intercept and sign an outbound message.
     * 
     * @param {string} message - Message to sign
     * @returns {Object} Signed envelope
     */
    outbound(message) {
      const envelope = protocol.sign(message);
      
      if (onSign) {
        onSign(envelope);
      }
      
      return envelope;
    },
    
    /**
     * Intercept and verify an inbound message.
     * 
     * @param {Object} envelope - Received envelope
     * @param {Buffer} senderPublicKeyRaw - Sender's public key
     * @returns {{ valid: boolean, message: string, error?: string }}
     */
    inbound(envelope, senderPublicKeyRaw) {
      const result = protocol.verify(envelope, senderPublicKeyRaw);
      
      if (onVerify) {
        onVerify(result);
      }
      
      return {
        valid: result.valid,
        message: envelope.message,
        error: result.error,
      };
    },
  };
}
