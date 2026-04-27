/**
 * @module karma/mint
 * @description Minting authority for KarmaTokens.
 * 
 * Controls who can mint what, enforces class-specific rules,
 * and prevents gaming through rate limiting.
 * 
 * Born: April 13, 2026 — Buenos Aires midnight
 */

import { TokenClass, getTokenClass, createToken } from './token.js';

/**
 * Default minting rules per token class.
 */
const DEFAULT_MINT_RULES = {
  SEED: {
    allowedIssuers: ['pitstop', 'moltbook', 'community'], // Any verified issuer
    requiresEvidence: false,
    maxPerDay: 1000, // Rate limit
  },
  SHIELD: {
    allowedIssuers: ['pitstop'], // Only Pitstop scan results
    requiresEvidence: true,
    maxPerDay: 100,
  },
  SOUL: {
    allowedIssuers: ['system'], // Only system events (milestones)
    requiresEvidence: true,
    maxPerDay: 10,
  },
  GENESIS: {
    allowedIssuers: ['system', 'genesis-ceremony'], // Special issuers
    requiresEvidence: false,
    maxPerDay: 1, // Very limited
    cutoffDate: '2026-06-01T00:00:00Z', // Default cutoff (configurable)
  },
  TERRA: {
    allowedIssuers: ['terra-verifier', 'community'], // Verified by witnesses
    requiresEvidence: true, // MUST have evidence
    maxPerDay: 50,
  },
};

/**
 * Milestone definitions for Soul tokens.
 */
const SOUL_MILESTONES = {
  FIRST_SCAN: {
    reason: 'First Pitstop security scan',
    amount: 1,
    check: (context) => context.scanCount === 1,
  },
  UPTIME_100: {
    reason: '100 days uptime',
    amount: 1,
    check: (context) => context.uptimeDays >= 100,
  },
  UPTIME_365: {
    reason: '365 days uptime',
    amount: 1,
    check: (context) => context.uptimeDays >= 365,
  },
  PERFECT_SCORE: {
    reason: 'First A+ security score',
    amount: 1,
    check: (context) => context.securityScore === 'A+',
  },
  VULNERABILITY_REPORTER: {
    reason: 'Reported first vulnerability',
    amount: 1,
    check: (context) => context.vulnerabilitiesReported >= 1,
  },
};

/**
 * MintAuthority — controls token minting and enforces rules.
 */
export class MintAuthority {
  /**
   * Create a new MintAuthority.
   * 
   * @param {Object} params
   * @param {Object} [params.rules] - Custom minting rules (overrides defaults)
   * @param {string} [params.genesisCutoff] - Genesis token cutoff date (ISO 8601)
   */
  constructor({ rules = {}, genesisCutoff = null } = {}) {
    /** @type {Object} Minting rules per class */
    this.rules = { ...DEFAULT_MINT_RULES, ...rules };
    
    // Override Genesis cutoff if provided
    if (genesisCutoff) {
      this.rules.GENESIS.cutoffDate = genesisCutoff;
    }
    
    /** @type {Map<string, Object>} Rate limiting tracker: recipient_did -> { class -> { count, windowStart } } */
    this.rateLimits = new Map();
  }
  
  /**
   * Check if minting is allowed based on rules.
   * 
   * @param {string} tokenClass - Token class name
   * @param {string} issuer - Issuer identifier (e.g., 'pitstop', 'system')
   * @param {Object} [evidence] - Evidence object
   * @returns {Object} { allowed: boolean, error?: string }
   * @private
   */
  _checkMintRules(tokenClass, issuer, evidence = null) {
    const rules = this.rules[tokenClass];
    if (!rules) {
      return { allowed: false, error: `No minting rules defined for class ${tokenClass}` };
    }
    
    // Check allowed issuers
    if (!rules.allowedIssuers.includes(issuer)) {
      return { allowed: false, error: `Issuer ${issuer} not authorized to mint ${tokenClass}` };
    }
    
    // Check evidence requirement
    if (rules.requiresEvidence && !evidence) {
      return { allowed: false, error: `Evidence required for ${tokenClass} tokens` };
    }
    
    // Check Genesis cutoff date
    if (tokenClass === 'GENESIS') {
      const cutoffDate = new Date(rules.cutoffDate);
      const now = new Date();
      if (now > cutoffDate) {
        return { allowed: false, error: `Genesis minting window closed on ${rules.cutoffDate}` };
      }
    }
    
    // Check Terra evidence structure
    if (tokenClass === 'TERRA' && evidence) {
      if (!evidence.type || typeof evidence.type !== 'string') {
        return { allowed: false, error: 'Terra evidence must include type field' };
      }
      if (!evidence.description || typeof evidence.description !== 'string') {
        return { allowed: false, error: 'Terra evidence must include description field' };
      }
      // Optional fields: photo_hash, gps, witness_did, partner_did
    }
    
    return { allowed: true };
  }
  
  /**
   * Check rate limiting for a recipient.
   * 
   * @param {string} recipient_did - Recipient DID
   * @param {string} tokenClass - Token class name
   * @returns {Object} { allowed: boolean, error?: string }
   * @private
   */
  _checkRateLimit(recipient_did, tokenClass) {
    const rules = this.rules[tokenClass];
    if (!rules || !rules.maxPerDay) {
      return { allowed: true };
    }
    
    const now = Date.now();
    const windowDuration = 24 * 60 * 60 * 1000; // 24 hours in ms
    
    // Get or create rate limit tracker for this recipient
    if (!this.rateLimits.has(recipient_did)) {
      this.rateLimits.set(recipient_did, {});
    }
    
    const recipientLimits = this.rateLimits.get(recipient_did);
    
    // Get or create tracker for this class
    if (!recipientLimits[tokenClass]) {
      recipientLimits[tokenClass] = { count: 0, windowStart: now };
    }
    
    const classLimit = recipientLimits[tokenClass];
    
    // Reset window if expired
    if (now - classLimit.windowStart > windowDuration) {
      classLimit.count = 0;
      classLimit.windowStart = now;
    }
    
    // Check limit
    if (classLimit.count >= rules.maxPerDay) {
      return { allowed: false, error: `Rate limit exceeded: max ${rules.maxPerDay} ${tokenClass} tokens per day` };
    }
    
    return { allowed: true };
  }
  
  /**
   * Increment rate limit counter.
   * 
   * @param {string} recipient_did - Recipient DID
   * @param {string} tokenClass - Token class name
   * @private
   */
  _incrementRateLimit(recipient_did, tokenClass) {
    const recipientLimits = this.rateLimits.get(recipient_did);
    if (recipientLimits && recipientLimits[tokenClass]) {
      recipientLimits[tokenClass].count++;
    }
  }
  
  /**
   * Check if a Soul milestone condition is met.
   * 
   * @param {string} milestoneKey - Milestone identifier (e.g., 'FIRST_SCAN')
   * @param {Object} context - Context data for milestone check
   * @returns {Object} { met: boolean, reason?: string, amount?: number }
   */
  checkSoulMilestone(milestoneKey, context) {
    const milestone = SOUL_MILESTONES[milestoneKey];
    if (!milestone) {
      return { met: false, reason: `Unknown milestone: ${milestoneKey}` };
    }
    
    const met = milestone.check(context);
    return {
      met,
      reason: milestone.reason,
      amount: milestone.amount,
    };
  }
  
  /**
   * Mint a new token.
   * Validates rules, creates token, and updates rate limits.
   * 
   * @param {Object} protocol - InfinityProtocol instance (issuer)
   * @param {string} recipient_did - Recipient DID
   * @param {string} tokenClass - Token class name
   * @param {number} amount - Token amount
   * @param {string} reason - Reason for minting
   * @param {string} chain_prev - Hash of previous token in recipient's ledger chain
   * @param {string} [issuer='system'] - Issuer identifier (for rule checking)
   * @param {Object} [evidence] - Optional evidence object
   * @returns {Object} Minted token
   * @throws {Error} If minting validation fails
   */
  mint(protocol, recipient_did, tokenClass, amount, reason, chain_prev, issuer = 'system', evidence = null) {
    // Validate token class
    const classConfig = getTokenClass(tokenClass);
    if (!classConfig) {
      throw new Error(`Invalid token class: ${tokenClass}`);
    }
    
    if (!classConfig.mintable) {
      throw new Error(`Token class ${tokenClass} is not mintable`);
    }
    
    // Check minting rules
    const rulesCheck = this._checkMintRules(tokenClass, issuer, evidence);
    if (!rulesCheck.allowed) {
      throw new Error(rulesCheck.error);
    }
    
    // Check rate limiting
    const rateLimitCheck = this._checkRateLimit(recipient_did, tokenClass);
    if (!rateLimitCheck.allowed) {
      throw new Error(rateLimitCheck.error);
    }
    
    // Create token
    const token = createToken(protocol, recipient_did, tokenClass, amount, reason, chain_prev, evidence);
    
    // Update rate limit
    this._incrementRateLimit(recipient_did, tokenClass);
    
    return token;
  }
  
  /**
   * Mint a Soul token for a milestone.
   * 
   * @param {Object} protocol - InfinityProtocol instance
   * @param {string} recipient_did - Recipient DID
   * @param {string} milestoneKey - Milestone identifier
   * @param {Object} context - Context data for milestone check
   * @param {string} chain_prev - Hash of previous token in recipient's ledger chain
   * @returns {Object} Minted Soul token
   * @throws {Error} If milestone not met or minting fails
   */
  mintSoulMilestone(protocol, recipient_did, milestoneKey, context, chain_prev) {
    const milestoneCheck = this.checkSoulMilestone(milestoneKey, context);
    if (!milestoneCheck.met) {
      throw new Error(`Milestone not met: ${milestoneKey}`);
    }
    
    const evidence = {
      milestone: milestoneKey,
      context,
    };
    
    return this.mint(
      protocol,
      recipient_did,
      'SOUL',
      milestoneCheck.amount,
      milestoneCheck.reason,
      chain_prev,
      'system',
      evidence
    );
  }
}
