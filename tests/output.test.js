/**
 * output.test.js - Unit tests for output formatter
 */

const { describe, it } = require('node:test');
const assert = require('node:assert');

// Capture stdout to verify output behavior
let stdoutData = '';
let stderrData = '';

function captureStdout() {
  stdoutData = '';
  const original = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk) => {
    stdoutData += chunk.toString();
    return original(chunk);
  };
  return () => {
    process.stdout.write = original;
  };
}

describe('output.formatValue', () => {
  const output = require('../src/output.js');

  it('should color IPv4 addresses in cyan', () => {
    const result = output.formatValue('A', '1.2.3.4');
    assert.ok(result.includes('\x1b[36m'), 'Should contain cyan color code');
  });

  it('should color IPv6 addresses in magenta', () => {
    const result = output.formatValue('AAAA', '::1');
    assert.ok(result.includes('\x1b[35m'), 'Should contain magenta color code');
  });

  it('should highlight MX priority number', () => {
    const result = output.formatValue('MX', '10 mail.example.com');
    assert.ok(result.includes('\x1b[33m'), 'Should contain yellow color code');
  });

  it('should leave other values uncolored', () => {
    const result = output.formatValue('TXT', 'v=spf1 ~all');
    assert.ok(!result.includes('\x1b[3'), 'Should not contain color codes');
  });
});

describe('output.display', () => {
  const output = require('../src/output.js');

  it('should display results without throwing', () => {
    const restore = captureStdout();
    try {
      const results = [{
        server: '8.8.8.8',
        port: 53,
        elapsed: 42,
        answers: [{ value: '1.2.3.4', ttl: 300 }],
        flags: { truncated: false, recursionAvailable: true },
      }];
      assert.doesNotThrow(() => {
        output.display('example.com', 'A', results, {});
      });
    } finally {
      restore();
    }
  });

  it('should display error results', () => {
    const restore = captureStdout();
    try {
      const results = [{ error: 'SERVFAIL' }];
      assert.doesNotThrow(() => {
        output.display('example.com', 'A', results, {});
      });
    } finally {
      restore();
    }
  });

  it('should support short output mode', () => {
    const restore = captureStdout();
    try {
      const results = [{
        server: '8.8.8.8',
        port: 53,
        elapsed: 10,
        answers: [{ value: '1.2.3.4', ttl: 300 }],
      }];
      output.display('example.com', 'A', results, { short: true });
      assert.ok(stdoutData.includes('1.2.3.4'), 'Should show IP in short mode');
    } finally {
      restore();
    }
  });
});