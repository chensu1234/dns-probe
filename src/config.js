/**
 * config.js - Configuration loading
 *
 * Loads optional YAML config file from --config or default locations.
 * Config values are merged with CLI options (CLI takes precedence).
 */

const fs = require('node:fs');
const path = require('node:path');
const YAML = require('yaml');

const DEFAULT_CONFIG_PATHS = [
  './config/dns-probe.yaml',
  './config/dns-probe.yml',
  path.join(process.env.HOME, '.config/dns-probe.yaml'),
];

/**
 * Load configuration from a YAML file and merge with CLI options.
 * @param {string|null} configPath - Explicit config file path, or null for auto-detect
 * @returns {Object} Merged configuration object
 */
function load(configPath) {
  const cfg = {};

  // Find config file
  const searchPaths = configPath
    ? [configPath]
    : DEFAULT_CONFIG_PATHS;

  for (const p of searchPaths) {
    try {
      if (fs.existsSync(p)) {
        const content = fs.readFileSync(p, 'utf8');
        const parsed = YAML.parse(content);
        Object.assign(cfg, parsed);
        break;
      }
    } catch (e) {
      // Skip unreadable files
    }
  }

  return cfg;
}

module.exports = { load };