/**
 * integration.test.js - Integration tests for dns-probe
 */

const { describe, it } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');

function runDnsProbe(args) {
  return new Promise((resolve) => {
    const binPath = path.join(__dirname, '..', 'bin', 'dns-probe');
    const proc = spawn('node', [binPath, ...args], {
      timeout: 15000,
    });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', d => stdout += d.toString());
    proc.stderr.on('data', d => stderr += d.toString());
    proc.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

describe('dns-probe CLI integration', () => {
  it('should show help with -h', async () => {
    const result = await runDnsProbe(['-h']);
    assert.strictEqual(result.code, 0);
    assert.ok(result.stdout.includes('DNS Probe'));
    assert.ok(result.stdout.includes('--type'));
  });

  it('should show help with --help', async () => {
    const result = await runDnsProbe(['--help']);
    assert.strictEqual(result.code, 0);
    assert.ok(result.stdout.includes('USAGE'));
  });

  it('should query a domain when given positional argument', async () => {
    const result = await runDnsProbe(['example.com']);
    // Exit code 0 or 2 (2 = DNS error, but we still got output)
    assert.ok([0, 2].includes(result.code));
    // Should have some output (query header, server info, etc.)
    assert.ok(result.stdout.includes('Query:'), 'Should show query header');
  });

  it('should output JSON with -j', async () => {
    const result = await runDnsProbe(['-j', 'example.com']);
    assert.ok([0, 2].includes(result.code));
    if (result.code === 0) {
      // If success, verify it's valid JSON
      assert.doesNotThrow(() => JSON.parse(result.stdout));
    }
  });

  it('should fail with invalid record type', async () => {
    const result = await runDnsProbe(['-t', 'INVALID', 'example.com']);
    assert.strictEqual(result.code, 2);
    assert.ok(result.stderr.includes('Invalid record type'));
  });

  it('should query MX records', async () => {
    const result = await runDnsProbe(['-t', 'MX', 'gmail.com']);
    assert.ok([0, 2].includes(result.code));
    assert.ok(result.stdout.includes('MX'), 'Should show MX header');
  });

  it('should query NS records', async () => {
    const result = await runDnsProbe(['-t', 'NS', 'com']);
    assert.ok([0, 2].includes(result.code));
    assert.ok(result.stdout.includes('NS') || result.stdout.includes('no records') || result.stdout.includes('Error'), 'Should show NS query result');
  });

  it('should accept multiple domains', async () => {
    const result = await runDnsProbe(['example.com', 'github.com']);
    assert.ok([0, 2].includes(result.code));
    assert.ok(result.stdout.includes('example.com'));
    assert.ok(result.stdout.includes('github.com'));
  });
});