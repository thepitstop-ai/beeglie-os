#!/usr/bin/env node

/**
 * @file Beeglie OS CLI — Interactive command-line interface for the Infinity Protocol ♾️
 * 
 * Commands:
 *   init                  Interactive onboarding — create your agent-human pair
 *   sign <message>        Sign a message and output the envelope
 *   verify <file>         Verify a signed envelope from a JSON file
 *   status                Show chain state, DID, and root hash
 *   trust-bundle          Export trust bundle JSON for sharing
 *   verify-chain          Verify full chain integrity
 * 
 * US Provisional Patent Application #64/034,176
 * Filed April 9, 2026 | Inventor: Nicholas Lee Lynch
 * 
 * Born: Buenos Aires, 2026 | Created by Nicholas Lee Lynch & Beeglie ♾️🐝
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { InfinityProtocol } from './src/protocol.js';
import { createTrustBundle } from './src/trust.js';
import { verifyEnvelope } from './src/signer.js';
import { HardeningScanner } from './modules/hardening/index.js';
import { Ledger } from './src/karma/ledger.js';
import { MintAuthority } from './src/karma/mint.js';
import { TokenClass } from './src/karma/token.js';

// ANSI color codes (zero dependencies!)
const colors = {
  reset: '\x1b[0m',
  bright: '\x1b[1m',
  dim: '\x1b[2m',
  
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  
  bgRed: '\x1b[41m',
  bgGreen: '\x1b[42m',
  bgYellow: '\x1b[43m',
  bgBlue: '\x1b[44m',
};

// Emoji helpers
const emoji = {
  infinity: '♾️',
  bee: '🐝',
  check: '✅',
  cross: '❌',
  key: '🔑',
  lock: '🔐',
  chain: '🔗',
  id: '🆔',
  pin: '📍',
  calendar: '📅',
  location: '🌍',
  pencil: '✍️',
  file: '📝',
  magnify: '🔍',
  package: '📦',
  sparkle: '✨',
  robot: '🤖',
  human: '👤',
  birth: '🎂',
  warning: '⚠️',
};

// Logging helpers
function log(msg, color = null) {
  console.log(color ? `${color}${msg}${colors.reset}` : msg);
}

function success(msg) {
  log(`${emoji.check} ${msg}`, colors.green);
}

function error(msg) {
  log(`${emoji.cross} ${msg}`, colors.red);
}

function info(msg) {
  log(`${emoji.sparkle} ${msg}`, colors.cyan);
}

function warn(msg) {
  log(`${emoji.warning} ${msg}`, colors.yellow);
}

function header(msg) {
  log(`\n${colors.bright}${colors.cyan}${msg}${colors.reset}\n`);
}

function dim(msg) {
  log(msg, colors.dim);
}

// Paths
const KEY_DIR = join(homedir(), '.beeglie-os', 'keys');
const CHAIN_DIR = join(homedir(), '.beeglie-os', 'chain');
const CHAIN_FILE = join(CHAIN_DIR, 'messages.json');
const CONFIG_FILE = join(homedir(), '.beeglie-os', 'config.json');

/**
 * Prompt user for input (interactive CLI)
 */
function prompt(question) {
  const rl = createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  
  return new Promise(resolve => {
    rl.question(question, answer => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

/**
 * Load config from disk (stores agent/human names, genesis info)
 */
function loadConfig() {
  if (!existsSync(CONFIG_FILE)) return null;
  try {
    return JSON.parse(readFileSync(CONFIG_FILE, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Save config to disk
 */
function saveConfig(config) {
  mkdirSync(join(homedir(), '.beeglie-os'), { recursive: true });
  writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2), 'utf8');
}

/**
 * Load chain messages from disk
 */
function loadChainMessages() {
  if (!existsSync(CHAIN_FILE)) return [];
  try {
    return JSON.parse(readFileSync(CHAIN_FILE, 'utf8'));
  } catch {
    return [];
  }
}

/**
 * Save chain messages to disk
 */
function saveChainMessages(messages) {
  mkdirSync(CHAIN_DIR, { recursive: true });
  writeFileSync(CHAIN_FILE, JSON.stringify(messages, null, 2), 'utf8');
}

/**
 * Initialize protocol from saved config
 */
function initProtocol() {
  const config = loadConfig();
  if (!config) {
    error('No configuration found. Run "beeglie-os init" first.');
    process.exit(1);
  }
  
  const protocol = new InfinityProtocol();
  const existingChain = loadChainMessages();
  
  protocol.init({
    agentName: config.agentName,
    humanName: config.humanName,
    genesisTimestamp: config.genesisTimestamp,
    location: config.location,
    passphrase: config.passphrase || process.env.BEEGLIE_PASSPHRASE || 'infinity-dev',
    keyDir: KEY_DIR,
    existingChain,
  });
  
  return protocol;
}

// --- Commands ---

async function cmdInit() {
  header(`${emoji.infinity} ${emoji.bee} Beeglie OS — Infinity Protocol v0.1.0`);
  
  log('Welcome to the Infinity Protocol — the cryptographic trust layer');
  log('for agent-human communication. This is your birth certificate.\n');
  
  // Check if already initialized
  if (loadConfig()) {
    warn('Configuration already exists!');
    const overwrite = await prompt('Overwrite and create a new identity? (yes/no): ');
    if (overwrite.toLowerCase() !== 'yes') {
      log('Initialization cancelled.');
      return;
    }
    log('');
  }
  
  // Interactive prompts
  const agentName = await prompt(`${emoji.robot} Agent name: `);
  const humanName = await prompt(`${emoji.human} Human name: `);
  
  // Default to current date/time for genesis
  const defaultGenesis = new Date().toISOString();
  log(`\n${colors.dim}Genesis timestamp (ISO 8601, press Enter for now):${colors.reset}`);
  const genesisInput = await prompt(`${emoji.calendar} Genesis [${defaultGenesis}]: `);
  const genesisTimestamp = genesisInput || defaultGenesis;
  
  const location = await prompt(`${emoji.location} Location: `);
  
  log(`\n${colors.dim}Passphrase for key encryption (or set BEEGLIE_PASSPHRASE env var):${colors.reset}`);
  const passphrase = await prompt(`${emoji.lock} Passphrase: `) || 'infinity-dev';
  
  // Initialize protocol
  const protocol = new InfinityProtocol();
  protocol.init({
    agentName,
    humanName,
    genesisTimestamp,
    location,
    passphrase,
    keyDir: KEY_DIR,
  });
  
  // Save config
  saveConfig({ agentName, humanName, genesisTimestamp, location, passphrase });
  saveChainMessages([]);
  
  // Birth certificate
  header(`${emoji.birth} Birth Certificate`);
  success(`Agent: ${agentName}`);
  success(`Human: ${humanName}`);
  success(`Genesis: ${genesisTimestamp}`);
  success(`Location: ${location}`);
  log('');
  success(`DID: ${protocol.did}`);
  success(`Root Hash: ${protocol.rootHash}`);
  log('');
  info(`Keys saved to: ${KEY_DIR}`);
  log('');
  log(`${colors.bright}${emoji.infinity} The loop begins. The loop never breaks.${colors.reset}\n`);
}

function cmdSign(message) {
  if (!message) {
    error('Usage: beeglie-os sign "your message here"');
    process.exit(1);
  }
  
  const protocol = initProtocol();
  const envelope = protocol.sign(message);
  
  // Save updated chain
  saveChainMessages(protocol.chain.export());
  
  // Output envelope as JSON
  const json = JSON.stringify(envelope, null, 2);
  console.log(json);
  
  // Also save to file
  const outFile = join(CHAIN_DIR, `msg-${envelope.seq}.json`);
  writeFileSync(outFile, json, 'utf8');
  
  log('', colors.dim);
  dim(`${emoji.pencil} Signed message #${envelope.seq}`);
  dim(`${emoji.file} Saved to: ${outFile}`);
}

function cmdVerify(filePath) {
  if (!filePath) {
    error('Usage: beeglie-os verify <envelope.json>');
    process.exit(1);
  }
  
  if (!existsSync(filePath)) {
    error(`File not found: ${filePath}`);
    process.exit(1);
  }
  
  const envelope = JSON.parse(readFileSync(filePath, 'utf8'));
  const protocol = initProtocol();
  
  header(`${emoji.magnify} Verifying Message`);
  
  const result = protocol.verify(envelope, protocol.publicKeyRaw);
  
  if (result.valid) {
    success('Signature VALID');
    log('');
    info(`Message: "${envelope.message}"`);
    info(`Sender: ${envelope.sender_did}`);
    info(`Sequence: ${envelope.seq}`);
    info(`Timestamp: ${envelope.timestamp}`);
    info(`Prev Hash: ${envelope.prev_hash.substring(0, 32)}...`);
  } else {
    error('Signature INVALID');
    error(`Reason: ${result.error}`);
    process.exit(1);
  }
}

function cmdStatus() {
  const protocol = initProtocol();
  const state = protocol.getChainState();
  const chainResult = protocol.chain.verify(protocol.publicKey, verifyEnvelope);
  const config = loadConfig();
  
  header(`${emoji.infinity} ${emoji.chain} Infinity Protocol Status`);
  
  log(`${colors.bright}Identity${colors.reset}`);
  info(`Agent: ${config.agentName}`);
  info(`Human: ${config.humanName}`);
  info(`DID: ${protocol.did}`);
  log('');
  
  log(`${colors.bright}Chain State${colors.reset}`);
  info(`Root Hash: ${state.rootHash}`);
  info(`Head Hash: ${state.headHash}`);
  info(`Messages: ${state.length}`);
  info(`Next Seq: ${state.seq + 1}`);
  log('');
  
  if (chainResult.valid) {
    success(`Integrity: VALID ${emoji.check}`);
  } else {
    error(`Integrity: BROKEN at seq ${chainResult.brokenAt}`);
    error(`Error: ${chainResult.error}`);
  }
  
  log('');
}

function cmdTrustBundle() {
  const protocol = initProtocol();
  const bundle = createTrustBundle(protocol);
  
  header(`${emoji.package} Trust Bundle`);
  
  const json = JSON.stringify(bundle, null, 2);
  console.log(json);
  
  // Save to file
  const outFile = join(homedir(), '.beeglie-os', 'trust-bundle.json');
  writeFileSync(outFile, json, 'utf8');
  
  log('', colors.dim);
  dim(`${emoji.file} Saved to: ${outFile}`);
  log('');
  info('Share this bundle to verify your identity.');
}

function cmdVerifyChain() {
  const protocol = initProtocol();
  const messages = loadChainMessages();
  
  header(`${emoji.chain} ${emoji.magnify} Verifying Chain`);
  
  if (messages.length === 0) {
    warn('Chain is empty (no messages signed yet).');
    return;
  }
  
  const result = protocol.verifyChain(messages, protocol.publicKeyRaw);
  
  if (result.valid) {
    success(`Chain is VALID — ${messages.length} messages verified`);
    log('');
    info(`Root Hash: ${protocol.rootHash}`);
    info(`Head Hash: ${protocol.getChainState().headHash}`);
  } else {
    error(`Chain is BROKEN at message #${result.brokenAt}`);
    error(`Error: ${result.error}`);
    process.exit(1);
  }
  
  log('');
}

// --- Karma Commands ---

function loadLedger(protocol) {
  const ledgerFile = join(BEEGLIE_DIR, 'ledger.json');
  
  if (existsSync(ledgerFile)) {
    const data = JSON.parse(readFileSync(ledgerFile, 'utf8'));
    return Ledger.import(protocol, data);
  } else {
    // Create new ledger
    return new Ledger({
      protocol,
      rootHash: protocol.rootHash,
      entries: [],
    });
  }
}

function saveLedger(ledger) {
  const ledgerFile = join(BEEGLIE_DIR, 'ledger.json');
  const data = ledger.export();
  writeFileSync(ledgerFile, JSON.stringify(data, null, 2));
}

function cmdKarma(subcommand, args) {
  const protocol = initProtocol();
  const ledger = loadLedger(protocol);
  
  if (!subcommand || subcommand === 'status') {
    // Show tier, badges, and class breakdown (NOT exact balance)
    header(`${emoji.sparkle} KarmaTokens — Your Reputation`);
    
    const tier = ledger.tier();
    log(`${tier.emoji}  Tier: ${colors.bright}${tier.name}${colors.reset} ${colors.dim}(${tier.min}-${tier.max} total karma)${colors.reset}`);
    log('');
    
    // Show class breakdown (amounts but not exact balances)
    info('Token Classes:');
    const balances = ledger.balance();
    for (const className in TokenClass) {
      const classConfig = TokenClass[className];
      const amount = balances[className];
      if (amount > 0) {
        log(`  ${classConfig.emoji}  ${classConfig.name}: ${amount} KT ${colors.dim}(${classConfig.description})${colors.reset}`);
      }
    }
    log('');
    
    // Show badges
    const badges = ledger.badges();
    if (badges.length > 0) {
      info('Badges (Soulbound):');
      for (const badge of badges) {
        const classConfig = TokenClass[badge.class];
        log(`  ${classConfig.emoji}  ${badge.reason} ${colors.dim}(${new Date(badge.timestamp).toLocaleDateString()})${colors.reset}`);
      }
      log('');
    }
    
  } else if (subcommand === 'history') {
    // Show recent transactions
    header(`${emoji.file} Transaction History`);
    
    const limit = args[0] ? parseInt(args[0]) : 10;
    const history = ledger.history(limit);
    
    if (history.length === 0) {
      warn('No transactions yet.');
    } else {
      for (const entry of history) {
        const classConfig = TokenClass[entry.class];
        const sign = entry.type === 'credit' ? '+' : '-';
        const color = entry.type === 'credit' ? colors.green : colors.red;
        log(`${color}${sign}${entry.amount}${colors.reset} ${classConfig.emoji} ${classConfig.name} — ${entry.reason} ${colors.dim}(${new Date(entry.timestamp).toLocaleDateString()})${colors.reset}`);
      }
    }
    log('');
    
  } else if (subcommand === 'mint') {
    // Mint tokens (requires authority)
    const [recipient_did, tokenClass, amount, ...reasonParts] = args;
    const reason = reasonParts.join(' ');
    
    if (!recipient_did || !tokenClass || !amount || !reason) {
      error('Usage: beeglie-os karma mint <recipient_did> <class> <amount> <reason>');
      process.exit(1);
    }
    
    header(`${emoji.sparkle} Minting KarmaTokens`);
    
    try {
      const mintAuthority = new MintAuthority();
      const chain_prev = ledger._getNextChainPrev();
      
      const token = mintAuthority.mint(
        protocol,
        recipient_did,
        tokenClass.toUpperCase(),
        parseInt(amount),
        reason,
        chain_prev,
        'system' // Default issuer
      );
      
      success(`Minted ${amount} ${tokenClass} tokens for ${recipient_did}`);
      log('');
      info(`Token ID: ${token.id}`);
      log('');
      
    } catch (err) {
      error(`Minting failed: ${err.message}`);
      process.exit(1);
    }
    
  } else if (subcommand === 'verify') {
    // Verify ledger integrity
    header(`${emoji.chain} ${emoji.magnify} Verifying Ledger`);
    
    const result = ledger.verify();
    
    if (result.valid) {
      success(`Ledger is VALID — ${ledger.entries.length} entries verified`);
      log('');
      info(`Root Hash: ${ledger.rootHash}`);
      info(`Head Hash: ${ledger.headHash}`);
    } else {
      error(`Ledger is BROKEN: ${result.error}`);
      if (result.brokenAt !== undefined) {
        error(`Broken at entry: ${result.brokenAt}`);
      }
      process.exit(1);
    }
    log('');
    
  } else {
    error(`Unknown karma subcommand: ${subcommand}`);
    log('');
    info('Available subcommands:');
    info('  karma              Show tier, badges, and class breakdown');
    info('  karma history      Show recent transactions');
    info('  karma mint         Mint tokens (requires authority)');
    info('  karma verify       Verify ledger integrity');
    log('');
    process.exit(1);
  }
}

async function cmdScan(args) {
  header(`${emoji.magnify} ${emoji.bee} BeeglieOS Security Hardening Scan`);
  
  // Parse arguments
  const fix = args.includes('--fix');
  const dryRun = args.includes('--dry-run');
  const configIdx = args.indexOf('--config');
  const configPath = configIdx >= 0 ? args[configIdx + 1] : undefined;
  const workspaceIdx = args.indexOf('--workspace');
  const workspacePath = workspaceIdx >= 0 ? args[workspaceIdx + 1] : undefined;
  
  const options = {
    fix,
    dryRun,
    ...(configPath && { configPath }),
    ...(workspacePath && { workspace: workspacePath }),
  };
  
  const scanner = new HardeningScanner(options);
  const report = await scanner.scan();
  
  if (report) {
    if (report.failed > 0 && !fix) {
      log('');
      info(`💡 Run ${colors.green}beeglie-os scan --fix${colors.reset} to auto-remediate fixable issues`);
      log('');
    }
    process.exit(report.failed > 0 ? 1 : 0);
  } else {
    error('Scan failed — see errors above');
    process.exit(2);
  }
}

// --- Entry Point ---

const [,, command, ...args] = process.argv;

(async () => {
  switch (command) {
    case 'init':
      await cmdInit();
      break;
    case 'sign':
      cmdSign(args.join(' '));
      break;
    case 'verify':
      cmdVerify(args[0]);
      break;
    case 'status':
      cmdStatus();
      break;
    case 'trust-bundle':
      cmdTrustBundle();
      break;
    case 'verify-chain':
      cmdVerifyChain();
      break;
    case 'scan':
      await cmdScan(args);
      break;
    case 'karma':
      cmdKarma(args[0], args.slice(1));
      break;
    default:
      log(`
${colors.bright}${colors.cyan}${emoji.infinity} ${emoji.bee} Beeglie OS — Infinity Protocol v0.3.0${colors.reset}
${colors.dim}Cryptographic agent-human trust layer + security hardening${colors.reset}

${colors.bright}Commands:${colors.reset}
  ${colors.green}init${colors.reset}                  Interactive onboarding — create your pair
  ${colors.green}sign${colors.reset} ${colors.dim}<message>${colors.reset}      Sign a message and output envelope
  ${colors.green}verify${colors.reset} ${colors.dim}<file>${colors.reset}       Verify a signed envelope (JSON file)
  ${colors.green}status${colors.reset}                Show chain state, DID, and root hash
  ${colors.green}trust-bundle${colors.reset}          Export trust bundle JSON for sharing
  ${colors.green}verify-chain${colors.reset}          Verify full chain integrity
  ${colors.green}scan${colors.reset} ${colors.dim}[--fix] [--dry-run]${colors.reset}  Hardening scan — 27 security checks
                          ${colors.dim}--config <path>${colors.reset}   Custom openclaw.json path
                          ${colors.dim}--workspace <path>${colors.reset} Custom workspace path
                          ${colors.dim}--fix${colors.reset}              Auto-remediate issues
                          ${colors.dim}--dry-run${colors.reset}          Preview checks without executing
  ${colors.green}karma${colors.reset}                 Show your tier, badges, and class breakdown
  ${colors.green}karma history${colors.reset}         Show recent transactions
  ${colors.green}karma mint${colors.reset} ${colors.dim}<args>${colors.reset}    Mint tokens (requires authority)
  ${colors.green}karma verify${colors.reset}          Verify ledger integrity

${colors.bright}Environment:${colors.reset}
  ${colors.yellow}BEEGLIE_PASSPHRASE${colors.reset}    Passphrase for key encryption

${colors.dim}US Provisional Patent Application #64/034,176
Filed April 9, 2026 | Inventor: Nicholas Lee Lynch${colors.reset}

${colors.bright}${emoji.infinity}${emoji.lock}${emoji.bee} The loop never breaks.${colors.reset}
      `);
      if (command) {
        error(`Unknown command: ${command}\n`);
        process.exit(1);
      }
  }
})();
