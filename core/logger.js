/**
 * 🐝 BeeglieOS — Logger
 * Structured logging with severity levels and audit trail
 */

import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export class Logger {
  constructor(module = 'core', logDir = null) {
    this.module = module;
    this.logDir = logDir || join(__dirname, '..', 'data', 'logs');
    if (!existsSync(this.logDir)) {
      mkdirSync(this.logDir, { recursive: true });
    }
  }

  _format(level, msg, data = {}) {
    return {
      timestamp: new Date().toISOString(),
      level,
      module: this.module,
      message: msg,
      ...data
    };
  }

  _write(entry) {
    const date = new Date().toISOString().split('T')[0];
    const logFile = join(this.logDir, `${date}.jsonl`);
    appendFileSync(logFile, JSON.stringify(entry) + '\n');
    
    // Console output with emoji
    const icons = { critical: '🚨', high: '⚠️', medium: '🔧', low: 'ℹ️', info: '📝', debug: '🔍' };
    const icon = icons[entry.level] || '📝';
    console.log(`${icon} [${this.module}] ${entry.message}`);
  }

  critical(msg, data) { this._write(this._format('critical', msg, data)); }
  high(msg, data) { this._write(this._format('high', msg, data)); }
  medium(msg, data) { this._write(this._format('medium', msg, data)); }
  low(msg, data) { this._write(this._format('low', msg, data)); }
  info(msg, data) { this._write(this._format('info', msg, data)); }
  debug(msg, data) { this._write(this._format('debug', msg, data)); }
}

export default Logger;
