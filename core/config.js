/**
 * 🐝 BeeglieOS — Core Configuration
 * Central config and constants for all modules
 */

import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export const CONFIG = {
  // Paths (configurable via constructor params or env vars)
  OPENCLAW_CONFIG: process.env.OPENCLAW_CONFIG || '/data/.openclaw/openclaw.json',
  WORKSPACE: process.env.WORKSPACE || '/data/.openclaw/workspace',
  BEEGLIE_OS_DIR: join(__dirname, '..'),
  DATA_DIR: join(__dirname, '..', 'data'),
  
  // Module settings
  hardening: {
    autoFix: false,          // Don't auto-fix by default — ask first
    reportDir: 'data/reports',
    backupBeforeFix: true,   // Always backup config before changes
  },
  
  immune: {
    signatureDir: 'data/signatures',
    updateInterval: 86400000, // 24h in ms
  },
  
  venom: {
    trapDir: 'data/traps',
    maxLabyrinthDepth: 50,   // Max steps before ejecting attacker
    tokenBurnRate: 'slow',   // slow|medium|aggressive
  },
  
  healing: {
    checkInterval: 300000,   // 5 min health checks
    maxAutoRestarts: 3,      // Before alerting human
    driftThreshold: 0.15,    // 15% config drift triggers alert
  },

  patches: {
    reportDir: 'data/reports',
    autoApply: false,        // Patches need human approval
    channel: 'telegram',     // Where to announce patches
  },

  // Severity levels
  severity: {
    CRITICAL: 'critical',    // Immediate action needed
    HIGH: 'high',            // Fix soon
    MEDIUM: 'medium',        // Should fix
    LOW: 'low',              // Nice to have
    INFO: 'info',            // FYI
  }
};

export default CONFIG;
