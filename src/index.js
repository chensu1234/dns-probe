/**
 * dns-probe - Advanced DNS lookup and diagnostic tool
 *
 * Core module that orchestrates DNS queries, output formatting,
 * and optional tracing based on CLI options.
 */

const dnsclient = require('./dns-client.js');
const output = require('./output.js');
const config = require('./config.js');
const trace = require('./trace.js');

/**
 * Run DNS probe for one or more domains.
 * @param {string[]} domains - Domain names to query
 * @param {Object} options - CLI options
 * @returns {Promise<void>}
 */
async function runProbe(domains, options) {
  // Load configuration (file-based overrides CLI)
  const cfg = config.load(options.config);

  // Merge CLI options with config (CLI takes precedence)
  const opts = { ...cfg, ...options };

  // Validate record type
  const validTypes = [
    'A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'PTR',
    'SRV', 'DNSKEY', 'DS', 'TLSA', 'CAA', 'NAPTR', 'ANY'
  ];
  const qtype = (opts.type || 'A').toUpperCase();
  if (!validTypes.includes(qtype) && qtype !== 'ANY') {
    throw new Error(`Invalid record type: ${opts.type}. Valid: ${validTypes.join(', ')}`);
  }

  if (opts.trace) {
    // Run trace mode (recursive delegation chain)
    for (const domain of domains) {
      await trace.traceDomain(domain, opts);
    }
    return;
  }

  // Standard query mode
  for (const domain of domains) {
    const results = [];

    for (let i = 0; i < (parseInt(opts.count || '1', 10)); i++) {
      const startTime = Date.now();
      const result = await dnsclient.query(domain, qtype, opts);
      const elapsed = Date.now() - startTime;
      results.push({ ...result, elapsed });
    }

    output.display(domain, qtype, results, opts);
  }
}

module.exports = { runProbe };