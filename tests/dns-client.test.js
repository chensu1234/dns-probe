/**
 * dns-client.test.js - Unit tests for DNS client
 */

const { describe, it, mock } = require('node:test');
const assert = require('node:assert');
const dnsclient = require('../src/dns-client.js');

describe('TYPE_MAP', () => {
  it('should contain all standard record types', () => {
    const expected = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'PTR', 'SRV', 'DNSKEY'];
    expected.forEach(type => {
      assert.ok(dnsclient.TYPE_MAP[type], `Missing type: ${type}`);
    });
  });

  it('should map types to correct numeric values', () => {
    assert.strictEqual(dnsclient.TYPE_MAP['A'], 1);
    assert.strictEqual(dnsclient.TYPE_MAP['AAAA'], 28);
    assert.strictEqual(dnsclient.TYPE_MAP['MX'], 15);
    assert.strictEqual(dnsclient.TYPE_MAP['DNSKEY'], 48);
  });
});

describe('encodeQuery', () => {
  it('should encode a basic DNS query', () => {
    const packet = dnsclient.encodeQuery('example.com', 'A', 12345);
    assert.ok(Buffer.isBuffer(packet));
    assert.ok(packet.length >= 12 + 7 + 4); // header + qname + qtype/qclass
  });

  it('should include correct query ID', () => {
    const packet = dnsclient.encodeQuery('example.com', 'A', 0xABCD);
    assert.strictEqual(packet.readUInt16BE(0), 0xABCD);
  });

  it('should set RD flag', () => {
    const flags = packet.readUInt16BE(2);
    assert.ok(flags & 0x0100, 'RD flag should be set');
  });
});

describe('parseRdata', () => {
  it('should parse A record rdata', () => {
    const buf = Buffer.from([93, 184, 216, 34]);
    const record = { type: 'A', rdata: buf };
    const result = dnsclient.parseRdata(record);
    assert.strictEqual(result, '93.184.216.34');
  });

  it('should parse AAAA record rdata', () => {
    const buf = Buffer.alloc(16);
    buf.writeUInt16BE(0x2606, 0);
    buf.writeUInt16BE(0x2800, 2);
    buf.writeUInt16BE(0x4000, 4);
    buf.writeUInt16BE(0x0022, 6);
    buf.writeUInt16BE(0x0000, 8);
    buf.writeUInt16BE(0x0000, 10);
    buf.writeUInt16BE(0x0000, 12);
    buf.writeUInt16BE(0x0001, 14);
    const record = { type: 'AAAA', rdata: buf };
    const result = dnsclient.parseRdata(record);
    assert.ok(result.includes(':'), 'Should be IPv6 format');
  });

  it('should handle unknown record types gracefully', () => {
    const buf = Buffer.from([1, 2, 3, 4]);
    const record = { type: 'UNKNOWN', rdata: buf };
    const result = dnsclient.parseRdata(record);
    assert.ok(result.startsWith('[UNKNOWN'), 'Should return hex for unknown');
  });
});