/**
 * @module karma/transfer
 * @description Token transfers between agents/humans.
 * 
 * Dual-signed transfer envelopes ensure both parties agree.
 * Only transferable token classes (Seed, Shield, Terra) allowed.
 * Soul and Genesis are soulbound — no transfers, ever.
 * 
 * Born: April 13, 2026 — Buenos Aires midnight
 */

import { sha256, createEnvelope, verifyEnvelope, canonicalize } from '../signer.js';
import { publicKeyFromRaw } from '../keys.js';
import { getTokenClass, createToken, verifyToken } from './token.js';

/**
 * Create a transfer envelope (sender initiates).
 * 
 * Transfer flow:
 * 1. Sender creates transfer envelope (signed by sender)
 * 2. Recipient accepts transfer (counter-signs)
 * 3. Both parties verify signatures
 * 4. Sender debits ledger, recipient credits ledger
 * 
 * @param {Object} sender_protocol - Sender's InfinityProtocol instance
 * @param {string} recipient_did - Recipient DID
 * @param {string} tokenClass - Token class name
 * @param {number} amount - Token amount
 * @param {string} reason - Reason for transfer
 * @param {string} sender_chain_prev - Hash of sender's last ledger entry
 * @returns {Object} Transfer envelope
 * @throws {Error} If validation fails
 */
export function createTransfer(sender_protocol, recipient_did, tokenClass, amount, reason, sender_chain_prev) {
  // Validate token class
  const classConfig = getTokenClass(tokenClass);
  if (!classConfig) {
    throw new Error(`Invalid token class: ${tokenClass}`);
  }
  
  if (classConfig.soulbound) {
    throw new Error(`Cannot transfer soulbound tokens (${tokenClass})`);
  }
  
  if (!classConfig.transferable) {
    throw new Error(`Token class ${tokenClass} is not transferable`);
  }
  
  // Validate inputs
  if (!Number.isInteger(amount) || amount <= 0) {
    throw new Error('Amount must be a positive integer');
  }
  
  if (!reason || typeof reason !== 'string') {
    throw new Error('Reason is required');
  }
  
  if (!recipient_did || typeof recipient_did !== 'string') {
    throw new Error('Recipient DID is required');
  }
  
  const timestamp = Date.now();
  const sender_did = sender_protocol.did;
  
  // Create transfer payload
  const transferPayload = {
    transfer_id: sha256(JSON.stringify({
      sender_did,
      recipient_did,
      class: tokenClass,
      amount,
      reason,
      timestamp,
    })),
    sender_did,
    recipient_did,
    class: tokenClass,
    amount,
    reason,
    timestamp,
    sender_chain_prev,
    sender_signature: null, // Will be set below
    recipient_signature: null, // Set when recipient accepts
    recipient_chain_prev: null, // Set when recipient accepts
  };
  
  // Sender signs the transfer (use createEnvelope directly for deterministic verification)
  const senderMessage = JSON.stringify({
    type: 'transfer_initiate',
    transfer: transferPayload,
  }, null, 0);
  
  const senderEnvelope = createEnvelope({
    message: senderMessage,
    privateKey: sender_protocol.privateKey,
    senderDid: sender_protocol.did,
    seq: 0,
    prevHash: sender_chain_prev,
  });
  
  transferPayload.sender_signature = senderEnvelope.signature;
  transferPayload._sender_envelope_timestamp = senderEnvelope.timestamp;
  
  return transferPayload;
}

/**
 * Accept a transfer (recipient counter-signs).
 * 
 * @param {Object} recipient_protocol - Recipient's InfinityProtocol instance
 * @param {Object} transfer_envelope - Transfer envelope from sender
 * @param {string} recipient_chain_prev - Hash of recipient's last ledger entry
 * @returns {Object} Fully-signed transfer envelope
 * @throws {Error} If validation fails
 */
export function acceptTransfer(recipient_protocol, transfer_envelope, recipient_chain_prev) {
  // Validate recipient
  if (transfer_envelope.recipient_did !== recipient_protocol.did) {
    throw new Error('Transfer recipient DID mismatch');
  }
  
  // Check token class is transferable
  const classConfig = getTokenClass(transfer_envelope.class);
  if (!classConfig) {
    throw new Error(`Invalid token class: ${transfer_envelope.class}`);
  }
  
  if (classConfig.soulbound || !classConfig.transferable) {
    throw new Error(`Cannot accept transfer of soulbound tokens (${transfer_envelope.class})`);
  }
  
  // Update transfer envelope with recipient info first (so we sign the complete thing)
  const acceptedTransfer = {
    ...transfer_envelope,
    recipient_signature: null,
    recipient_chain_prev,
  };
  
  // Recipient signs the complete transfer
  const recipientMessage = JSON.stringify({
    type: 'transfer_accept',
    transfer: acceptedTransfer,
  }, null, 0);
  
  const recipientEnvelope = createEnvelope({
    message: recipientMessage,
    privateKey: recipient_protocol.privateKey,
    senderDid: recipient_protocol.did,
    seq: 0,
    prevHash: recipient_chain_prev,
  });
  
  acceptedTransfer.recipient_signature = recipientEnvelope.signature;
  acceptedTransfer._recipient_envelope_timestamp = recipientEnvelope.timestamp;
  
  return acceptedTransfer;
}

/**
 * Verify a transfer envelope (both signatures).
 * 
 * @param {Object} transfer_envelope - Fully-signed transfer envelope
 * @param {Buffer} sender_pubkey - Sender's public key (raw)
 * @param {Buffer} recipient_pubkey - Recipient's public key (raw)
 * @returns {Object} { valid: boolean, error?: string }
 */
export function verifyTransfer(transfer_envelope, sender_pubkey, recipient_pubkey) {
  try {
    // Check required fields
    const requiredFields = [
      'transfer_id',
      'sender_did',
      'recipient_did',
      'class',
      'amount',
      'reason',
      'timestamp',
      'sender_chain_prev',
      'sender_signature',
      'recipient_signature',
      'recipient_chain_prev',
    ];
    
    for (const field of requiredFields) {
      if (!(field in transfer_envelope)) {
        return { valid: false, error: `Missing required field: ${field}` };
      }
    }
    
    // Check token class is transferable
    const classConfig = getTokenClass(transfer_envelope.class);
    if (!classConfig) {
      return { valid: false, error: `Invalid token class: ${transfer_envelope.class}` };
    }
    
    if (classConfig.soulbound || !classConfig.transferable) {
      return { valid: false, error: `Cannot transfer soulbound tokens (${transfer_envelope.class})` };
    }
    
    // Verify sender signature — reconstruct what was signed
    const senderTransferPayload = {
      ...transfer_envelope,
      sender_signature: null,
      recipient_signature: null,
      recipient_chain_prev: null,
      _sender_envelope_timestamp: undefined,
      _recipient_envelope_timestamp: undefined,
    };
    // Clean undefined keys
    delete senderTransferPayload._sender_envelope_timestamp;
    delete senderTransferPayload._recipient_envelope_timestamp;
    
    const senderMessage = JSON.stringify({
      type: 'transfer_initiate',
      transfer: senderTransferPayload,
    }, null, 0);
    
    const senderPubKey = Buffer.isBuffer(sender_pubkey) ? publicKeyFromRaw(sender_pubkey) : sender_pubkey;
    
    const senderEnvelope = {
      message: senderMessage,
      timestamp: transfer_envelope._sender_envelope_timestamp,
      sender_did: transfer_envelope.sender_did,
      signature: transfer_envelope.sender_signature,
      seq: 0,
      prev_hash: transfer_envelope.sender_chain_prev,
    };
    
    const senderVerification = verifyEnvelope(senderEnvelope, senderPubKey);
    if (!senderVerification.valid) {
      return { valid: false, error: `Sender signature invalid: ${senderVerification.error}` };
    }
    
    // Verify recipient signature — reconstruct what was signed
    // The recipient signed the transfer WITH _sender_envelope_timestamp but WITHOUT _recipient_envelope_timestamp
    const recipientTransferPayload = {
      ...transfer_envelope,
      recipient_signature: null,
    };
    delete recipientTransferPayload._recipient_envelope_timestamp;
    
    const recipientMessage = JSON.stringify({
      type: 'transfer_accept',
      transfer: recipientTransferPayload,
    }, null, 0);
    
    const recipientPubKey = Buffer.isBuffer(recipient_pubkey) ? publicKeyFromRaw(recipient_pubkey) : recipient_pubkey;
    
    const recipientEnvelope = {
      message: recipientMessage,
      timestamp: transfer_envelope._recipient_envelope_timestamp,
      sender_did: transfer_envelope.recipient_did,
      signature: transfer_envelope.recipient_signature,
      seq: 0,
      prev_hash: transfer_envelope.recipient_chain_prev,
    };
    
    const recipientVerification = verifyEnvelope(recipientEnvelope, recipientPubKey);
    if (!recipientVerification.valid) {
      return { valid: false, error: `Recipient signature invalid: ${recipientVerification.error}` };
    }
    
    return { valid: true };
    
  } catch (error) {
    return { valid: false, error: error.message };
  }
}

/**
 * Create tokens for both sender (debit) and recipient (credit) from transfer.
 * 
 * @param {Object} transfer_envelope - Verified transfer envelope
 * @returns {Object} { debitToken, creditToken }
 */
export function transferToTokens(transfer_envelope) {
  // Create debit token for sender
  const debitToken = {
    id: `${transfer_envelope.transfer_id}_debit`,
    class: transfer_envelope.class,
    amount: transfer_envelope.amount,
    issuer_did: transfer_envelope.sender_did,
    recipient_did: transfer_envelope.recipient_did,
    reason: `Transfer: ${transfer_envelope.reason}`,
    evidence: { transfer_id: transfer_envelope.transfer_id },
    timestamp: transfer_envelope.timestamp,
    signature: transfer_envelope.sender_signature,
    chain_prev: transfer_envelope.sender_chain_prev,
    envelope_timestamp: transfer_envelope._sender_envelope_timestamp,
    envelope_sender_did: transfer_envelope.sender_did,
    _from_transfer: true, // Flag so ledger knows this came from a verified transfer
  };
  
  // Create credit token for recipient
  const creditToken = {
    id: `${transfer_envelope.transfer_id}_credit`,
    class: transfer_envelope.class,
    amount: transfer_envelope.amount,
    issuer_did: transfer_envelope.sender_did,
    recipient_did: transfer_envelope.recipient_did,
    reason: `Received: ${transfer_envelope.reason}`,
    evidence: { transfer_id: transfer_envelope.transfer_id },
    timestamp: transfer_envelope.timestamp,
    signature: transfer_envelope.recipient_signature,
    chain_prev: transfer_envelope.recipient_chain_prev,
    envelope_timestamp: transfer_envelope._recipient_envelope_timestamp,
    envelope_sender_did: transfer_envelope.recipient_did,
    _from_transfer: true,
  };
  
  return { debitToken, creditToken };
}
