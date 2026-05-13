/**
 * dns-client.js - DNS query engine
 *
 * Uses Node.js built-in resolver for reliable queries, with
 * a raw UDP fallback for trace mode and DNSSEC record access.
 */

const dns = require('node:dns');
const util = require('node:util');

// Promisify built-in resolver methods
const resolve4 = util.promisify(dns.resolve4);
const resolve6 = util.promisify(dns.resolve6);
const resolveMx = util.promisify(dns.resolveMx);
const resolveTxt = util.promisify(dns.resolveTxt);
const resolveNs = util.promisify(dns.resolveNs);
const resolveCname = util.promisify(dns.resolveCname);
const resolveSoa = util.promisify(dns.resolveSoa);
const resolvePtr = util.promisify(dns.resolvePtr);
const resolveSrv = util.promisify(dns.resolveSrv);
const resolveAny = util.promisify(dns.resolveAny);

// Raw UDP utilities for trace mode
const dgram = require('node:dgram');

// DNS record type map
const TYPE_MAP = {
  A: 1, AAAA: 28, MX: 15, TXT: 16, NS: 2,
  CNAME: 5, SOA: 6, PTR: 12, SRV: 33,
  DNSKEY: 48, DS: 43, TLSA: 52, CAA: 257,
  NAPTR: 35, ANY: 255,
};

// For raw query encoding/decoding (trace mode)
function encodeName(name) {
  const labels = name.split('.').filter(Boolean);
  const parts = [];
  for (const label of labels) {
    parts.push(Buffer.from([label.length]), Buffer.from(label));
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function decodeName(buffer, offset) {
  const labels = [];
  let pos = offset;
  let jumped = false;

  while (true) {
    const length = buffer[pos];
    if (length === 0) { pos++; break; }
    if ((length & 0xC0) === 0xC0) {
      pos = ((length & 0x3F) << 8) | buffer[pos + 1];
      jumped = true;
    } else {
      labels.push(buffer.slice(pos + 1, pos + 1 + length).toString('utf8'));
      pos += 1 + length;
    }
  }
  return { name: labels.join('.'), bytesRead: jumped ? pos - offset + 1 : pos - offset + 1 };
}

function encodeQuery(name, type, id = 0) {
  const question = encodeName(name);
  const typeCode = TYPE_MAP[type.toUpperCase()] || 1;

  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // RD flag
  header.writeUInt16BE(1, 4);      // QDCOUNT
  header.writeUInt16BE(0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  const qClass = Buffer.alloc(4);
  qClass.writeUInt16BE(typeCode, 0);
  qClass.writeUInt16BE(1, 2); // CLASS IN

  return Buffer.concat([header, question, qClass]);
}

function decodeResponse(buffer) {
  if (buffer.length < 12) throw new Error('Packet too short');
  const flags = buffer.readUInt16BE(2);
  const qdCount = buffer.readUInt16BE(4);
  const anCount = buffer.readUInt16BE(6);
  const nsCount = buffer.readUInt16BE(8);
  const arCount = buffer.readUInt16BE(10);
  const rcode = flags & 0x000F;

  let offset = 12;
  for (let i = 0; i < qdCount; i++) {
    const { bytesRead } = decodeName(buffer, offset);
    offset += bytesRead + 4;
  }

  const TYPE_REVERSE = { 1: 'A', 2: 'NS', 5: 'CNAME', 28: 'AAAA', 15: 'MX', 6: 'SOA' };

  const parseSection = (count) => {
    const records = [];
    for (let i = 0; i < count; i++) {
      try {
        const { name, bytesRead } = decodeName(buffer, offset);
        offset += bytesRead;
        const rtype = buffer.readUInt16BE(offset); offset += 2;
        offset += 6; // class + TTL
        const rdLen = buffer.readUInt16BE(offset); offset += 2;
        const rdata = buffer.slice(offset, offset + rdLen); offset += rdLen;
        records.push({ name, type: TYPE_REVERSE[rtype] || rtype, rdata });
      } catch (e) { break; }
    }
    return records;
  };

  return { rcode, answers: parseSection(anCount), authority: parseSection(nsCount), additional: parseSection(arCount) };
}

function ipFromRdata(rdata) {
  if (rdata.length === 4) return `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
  return null;
}

/**
 * Send a raw DNS query over UDP (for trace mode).
 */
async function rawQuery(name, type, server, port, timeout) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const queryId = Math.floor(Math.random() * 0xFFFF);
    const packet = encodeQuery(name, type, queryId);
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { socket.close(); } catch (e) {}
      reject(new Error(`timeout after ${timeout}ms`));
    }, timeout);

    socket.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    socket.on('message', (msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        resolve(decodeResponse(msg));
      } catch (e) {
        reject(e);
      }
    });

    socket.send(packet, 0, packet.length, port || 53, server, (err) => {
      if (err && !settled) { settled = true; clearTimeout(timer); reject(err); }
    });
  });
}

/**
 * Format an answer value based on record type.
 */
function formatAnswer(type, value) {
  if (typeof value === 'object') {
    // MX record
    if (value.priority !== undefined) {
      return `${value.priority} ${value.exchange}`;
    }
    // SRV record
    if (value.name !== undefined && value.port !== undefined) {
      return `${value.weight || 0} ${value.port} ${value.name}`;
    }
    // NS/CNAME/PTR
    if (value !== null) {
      return value.name || value;
    }
  }
  return String(value);
}

/**
 * Perform a DNS query using the built-in resolver.
 * Returns standardized result object.
 */
async function query(domain, type, opts) {
  const server = opts.server || 'system';
  const timeout = parseInt(opts.timeout || '5000', 10);

  let answers = [];
  let error = null;

  try {
    switch (type.toUpperCase()) {
      case 'A':
        answers = await resolve4(domain);
        answers = answers.map(a => ({ value: a, type: 'A' }));
        break;
      case 'AAAA':
        answers = await resolve6(domain);
        answers = answers.map(a => ({ value: a, type: 'AAAA' }));
        break;
      case 'MX': {
        const mx = await resolveMx(domain);
        answers = mx.map(m => ({
          value: `${m.priority} ${m.exchange}`,
          type: 'MX',
          priority: m.priority,
        }));
        break;
      }
      case 'TXT': {
        const txt = await resolveTxt(domain);
        answers = txt.map(t => ({
          value: Array.isArray(t) ? t.join(' ') : t,
          type: 'TXT',
        }));
        break;
      }
      case 'NS':
        answers = await resolveNs(domain);
        answers = answers.map(a => ({ value: a, type: 'NS' }));
        break;
      case 'CNAME':
        const cname = await resolveCname(domain);
        answers = [{ value: cname, type: 'CNAME' }];
        break;
      case 'SOA': {
        const soa = await resolveSoa(domain);
        answers = [{
          value: `${soa.nsname} (serial:${soa.serial} refresh:${soa.refresh}s retry:${soa.retry}s expire:${soa.expire}s minimum:${soa.minimum}s)`,
          type: 'SOA',
        }];
        break;
      }
      case 'PTR':
        const ptr = await resolvePtr(domain);
        answers = [{ value: ptr, type: 'PTR' }];
        break;
      case 'SRV': {
        const srv = await resolveSrv(domain);
        answers = srv.map(s => ({
          value: `${s.weight || 0} ${s.port} ${s.name}`,
          type: 'SRV',
          name: s.name,
          port: s.port,
          weight: s.weight,
          priority: s.priority,
        }));
        break;
      }
      case 'ANY':
        const any = await resolveAny(domain);
        answers = any.map(a => ({ value: a.value || JSON.stringify(a), type: a.type }));
        break;
      default:
        // For types not supported by built-in resolver, attempt raw query
        try {
          const rawServer = opts.server || '8.8.8.8';
          const rawPort = parseInt(opts.port || '53', 10);
          const resp = await rawQuery(domain, type, rawServer, rawPort, timeout);
          if (resp.rcode !== 0) {
            error = `DNS error: rcode ${resp.rcode}`;
          } else {
            answers = resp.answers.map(r => ({ value: parseRdataRaw(r), type: r.type }));
          }
        } catch (e) {
          error = `Unsupported record type: ${type} (${e.message})`;
        }
    }
  } catch (err) {
    error = err.code || err.message;
  }

  return {
    server,
    port: parseInt(opts.port || '53', 10),
    answers,
    error,
  };
}

/**
 * Parse raw rdata into human-readable string.
 */
function parseRdataRaw(record) {
  try {
    const { type, rdata } = record;
    switch (type) {
      case 'A':
        if (rdata.length >= 4) return `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
        break;
      case 'AAAA': {
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(rdata.readUInt16BE(i).toString(16));
        return parts.join(':');
      }
      case 'NS': case 'CNAME': case 'PTR': {
        const { name } = decodeName(rdata, 0);
        return name;
      }
      default:
        return `[${type} ${rdata.length}B]`;
    }
  } catch (e) {
    return `[parse error]`;
  }
}

module.exports = { query, rawQuery, encodeQuery, decodeResponse, parseRdata: parseRdataRaw, TYPE_MAP };