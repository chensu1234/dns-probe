/**
 * output.js - Terminal output formatting for DNS probe results
 *
 * Handles both human-readable colored output and JSON machine-readable output.
 */

const util = require('node:util');

const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const CYAN = '\x1b[36m';
const MAGENTA = '\x1b[35m';

// ASCII art for section headers
const ICONS = {
  A: '🔵',
  AAAA: '🟣',
  MX: '📬',
  TXT: '📝',
  NS: '🏷️',
  CNAME: '↩️',
  SOA: '🛡️',
  PTR: '👆',
  SRV: '⚙️',
  DNSKEY: '🔑',
  DS: '🔗',
  TLSA: '🔒',
  CAA: '✅',
  NAPTR: '📋',
  ANY: '🌐',
};

/**
 * Format a single answer value with type-specific colorization.
 */
function formatValue(type, value) {
  // Highlight IPs, domains, numbers
  if (type === 'A' && /^\d+\.\d+\.\d+\.\d+$/.test(value)) {
    return `${CYAN}${value}${RESET}`;
  }
  if (type === 'AAAA' && value.includes(':')) {
    return `${MAGENTA}${value}${RESET}`;
  }
  if ((type === 'MX' || type === 'SRV') && /^\d+/.test(value)) {
    return value.replace(/^(\d+)/, `${YELLOW}$1${RESET}`);
  }
  return value;
}

/**
 * Display results for one domain in human-readable format.
 */
function display(domain, qtype, results, opts) {
  const icon = ICONS[qtype] || '📌';
  const count = results.length;

  console.log('');
  console.log(`${BOLD}${icon} Query: ${domain}  [${qtype}]${RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);

  // Server info (from first result)
  if (results[0]?.server) {
    console.log(`  ${DIM}Server: ${results[0].server}:${results[0].port}${RESET}`);
  }

  // Error case
  if (results[0]?.error) {
    console.log(`  ${RED}✗ Error: ${results[0].error}${RESET}`);
    return;
  }

  // Timing summary for multiple queries
  if (count > 1 && !opts.short) {
    const times = results.map(r => r.elapsed).sort((a, b) => a - b);
    const avg = times.reduce((s, t) => s + t, 0) / count;
    const min = times[0];
    const max = times[count - 1];
    console.log(`  ${DIM}Time: min=${min}ms avg=${avg.toFixed(1)}ms max=${max}ms (${count} queries)${RESET}`);
  } else if (results[0]?.elapsed) {
    console.log(`  ${DIM}Time: ${results[0].elapsed}ms${RESET}`);
  }

  // Print answers
  const answers = results[0]?.answers || [];

  if (answers.length === 0) {
    console.log(`  ${YELLOW}No records found${RESET}`);
  } else {
    if (opts.short) {
      // Short: just the values
      answers.forEach(a => console.log(`  ${formatValue(qtype, a.value)}`));
    } else {
      answers.forEach((a, i) => {
        const ttlStr = a.ttl !== undefined ? ` (TTL=${a.ttl}s)` : '';
        const valueStr = formatValue(qtype, a.value);
        console.log(`  ${GREEN}${String(i + 1).padStart(2, ' ')}${RESET}  ${valueStr}${DIM}${ttlStr}${RESET}`);
      });
    }
  }

  // Authority section
  if (!opts.short && results[0]?.authority?.length > 0) {
    console.log(`\n  ${BOLD}${DIM}Authority records:${RESET}`);
    results[0].authority.forEach(a => {
      console.log(`     ${CYAN}${a.value}${RESET} ${DIM}(TTL=${a.ttl}s)${RESET}`);
    });
  }

  // Additional section
  if (!opts.short && results[0]?.additional?.length > 0) {
    console.log(`\n  ${BOLD}${DIM}Additional records:${RESET}`);
    results[0].additional.forEach(a => {
      const extra = a.type === 'A' || a.type === 'AAAA' ? `${CYAN}${a.value}${RESET}` : a.value;
      console.log(`     ${a.type.padEnd(6)} ${extra} ${DIM}(TTL=${a.ttl}s)${RESET}`);
    });
  }

  // Flags
  if (!opts.short && results[0]?.flags) {
    const f = results[0].flags;
    const flagParts = [];
    if (f.truncated) flagParts.push(`${YELLOW}TC${RESET}`);
    if (f.recursionAvailable) flagParts.push(`${GREEN}RA${RESET}`);
    if (flagParts.length > 0) console.log(`  ${DIM}Flags: ${flagParts.join(' ')}${RESET}`);
  }

  console.log('');
}

/**
 * Format results as JSON for machine consumption.
 */
function displayJSON(domain, qtype, results, opts) {
  const output = results.map(r => ({
    domain,
    type: qtype,
    server: r.server,
    port: r.port,
    elapsed_ms: r.elapsed,
    answers: (r.answers || []).map(a => ({
      value: a.value,
      type: a.type,
      ttl: a.ttl,
    })),
    authority: (r.authority || []).map(a => ({
      value: a.value,
      type: a.type,
      ttl: a.ttl,
    })),
    additional: (r.additional || []).map(a => ({
      value: a.value,
      type: a.type,
      ttl: a.ttl,
    })),
    flags: r.flags,
    error: r.error,
  }));

  console.log(JSON.stringify(output, null, opts.verbose ? 2 : 0));
}

module.exports = { display, displayJSON };