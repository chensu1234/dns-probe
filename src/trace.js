/**
 * trace.js - DNS delegation chain tracing
 *
 * Implements dig +trace style resolution path discovery:
 * walks from root servers down through the delegation chain
 * to the authoritative nameservers for a domain.
 */

const dgram = require('node:dgram');
const util = require('node:util');

// ANSI color codes (same as output.js)
const RESET = '\x1b[0m';
const YELLOW = '\x1b[33m';
const CYAN = '\x1b[36m';
const RED = '\x1b[31m';

// Root nameservers (hard-coded bootstrap)
const ROOT_SERVERS = [
  { ip: '198.41.0.4', name: 'a.root-servers.net' },
  { ip: '199.9.14.201', name: 'b.root-servers.net' },
  { ip: '192.33.4.12',  name: 'c.root-servers.net' },
  { ip: '199.7.91.13',  name: 'd.root-servers.net' },
  { ip: '192.203.230.10', name: 'e.root-servers.net' },
  { ip: '192.5.5.241',  name: 'f.root-servers.net' },
  { ip: '192.112.36.4', name: 'g.root-servers.net' },
  { ip: '198.97.190.10', name: 'h.root-servers.net' },
  { ip: '192.36.148.17', name: 'i.root-servers.net' },
  { ip: '192.58.128.30', name: 'j.root-servers.net' },
  { ip: '193.0.14.129', name: 'k.root-servers.net' },
  { ip: '199.7.83.42',  name: 'l.root-servers.net' },
  { ip: '202.12.27.33', name: 'm.root-servers.net' },
];

const TYPE_MAP = { A: 1, AAAA: 28, NS: 2, CNAME: 5 };

function encodeQuery(name, type, id = 0) {
  const labels = name.split('.').filter(Boolean);
  const parts = [];
  for (const label of labels) {
    parts.push(Buffer.from([label.length]), Buffer.from(label));
  }
  parts.push(Buffer.from([0]));
  const typeCode = TYPE_MAP[type] || 1;

  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  const qClass = Buffer.alloc(4);
  qClass.writeUInt16BE(typeCode, 0);
  qClass.writeUInt16BE(1, 2);

  return Buffer.concat([header, Buffer.concat(parts), qClass]);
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
    let len = buffer[offset];
    while (len !== 0) {
      if ((len & 0xC0) === 0xC0) { offset += 2; break; }
      offset += 1 + len;
      len = buffer[offset];
    }
    offset += 5;
  }

  const TYPE_REVERSE = { 1: 'A', 2: 'NS', 5: 'CNAME', 28: 'AAAA' };

  const parseRecords = (count) => {
    const records = [];
    for (let i = 0; i < count; i++) {
      try {
        let jumped = false;
        let labels = [];
        let pos = offset;
        while (true) {
          const len = buffer[pos];
          if (len === 0) { pos++; break; }
          if ((len & 0xC0) === 0xC0) {
            pos = ((len & 0x3F) << 8) | buffer[pos + 1];
            jumped = true;
          } else {
            labels.push(buffer.slice(pos + 1, pos + 1 + len).toString('utf8'));
            pos += 1 + len;
          }
        }
        offset = pos;
        const rtype = buffer.readUInt16BE(offset); offset += 2;
        offset += 6; // class + TTL
        const rdLen = buffer.readUInt16BE(offset); offset += 2;
        const rdata = buffer.slice(offset, offset + rdLen); offset += rdLen;

        const name = labels.join('.');
        records.push({ name, type: TYPE_REVERSE[rtype] || rtype, rdata });
      } catch (e) { break; }
    }
    return records;
  };

  return {
    rcode,
    answers: parseRecords(anCount),
    authority: parseRecords(nsCount),
    additional: parseRecords(arCount),
  };
}

function ipFromRdata(rdata) {
  if (rdata.length === 4) return `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
  return null;
}

async function sendQuery(name, type, server, port, timeout) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const queryId = Math.floor(Math.random() * 0xFFFF);
    const packet = encodeQuery(name, type, queryId);
    let settled = false;

    const timer = setTimeout(() => {
      settled = true;
      try { socket.close(); } catch (e) {}
      reject(new Error('timeout'));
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
        const resp = decodeResponse(msg);
        resolve(resp);
      } catch (e) {
        reject(e);
      }
    });

    socket.send(packet, 0, packet.length, port || 53, server, (err) => {
      if (err && !settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
  });
}

/**
 * Trace DNS resolution path for a domain.
 * Walks from root servers → TLD → authoritative nameservers → final answer.
 */
async function traceDomain(domain, opts) {
  const timeout = parseInt(opts.timeout || '5000', 10);
  const indent = (n) => '  '.repeat(n);

  console.log(`\n${'='.repeat(60)}`);
  console.log(` TRACE: ${domain}`);
  console.log(`${'='.repeat(60)}\n`);

  // Build the delegation chain: split domain into labels
  const labels = domain.split('.').reverse();
  // Start from root (empty label)
  const chain = [''];
  for (let i = 0; i < labels.length; i++) {
    chain.push(labels.slice(labels.length - i - 1).reverse().join('.'));
  }

  // Start with root servers
  let currentServers = ROOT_SERVERS.map(r => ({ ip: r.ip, name: r.name }));
  let depth = 0;

  for (const target of chain) {
    if (target === '') {
      // Root: query for next level
      const nextTarget = labels.slice().reverse().slice(0, 1).join('.');
      if (!nextTarget) continue;
      console.log(`${indent(depth)}${'>'.repeat(4)} Query root for: ${nextTarget}`);

      let found = false;
      for (const srv of currentServers.slice(0, 3)) {
        try {
          const resp = await sendQuery(nextTarget, 'NS', srv.ip, 53, timeout);
          if (resp.authority.length > 0) {
            console.log(`${indent(depth)}  ${srv.name} (${srv.ip}) →`);
            for (const auth of resp.authority) {
              console.log(`${indent(depth)}    ${CYAN}${auth.name}${RESET}`);
            }
            // Resolve NS to IPs for next hop
            const nsIps = [];
            for (const auth of resp.authority) {
              try {
                const ipResp = await sendQuery(auth.name, 'A', srv.ip, 53, timeout);
                for (const a of ipResp.answers) {
                  const ip = ipFromRdata(a.rdata);
                  if (ip) nsIps.push({ ip, name: auth.name });
                }
              } catch (e) {}
            }
            if (nsIps.length > 0) {
              currentServers = nsIps;
              found = true;
              depth++;
              break;
            }
          }
        } catch (e) {}
      }
      continue;
    }

    console.log(`${indent(depth)} Query: ${target}`);

    // Try current servers to find delegation
    let found = false;
    for (const srv of currentServers.slice(0, 3)) {
      try {
        // Try NS records for this target
        const resp = await sendQuery(target, 'NS', srv.ip, 53, timeout);
        if (resp.rcode === 0 && resp.authority.length > 0) {
          console.log(`${indent(depth)}  ${srv.name} (${srv.ip}) →`);
          for (const auth of resp.authority) {
            console.log(`${indent(depth)}    NS: ${CYAN}${auth.name}${RESET}`);
          }

          // Resolve NS to IPs
          const nsIps = [];
          for (const auth of resp.authority) {
            try {
              const ipResp = await sendQuery(auth.name, 'A', srv.ip, 53, timeout);
              for (const a of ipResp.answers) {
                const ip = ipFromRdata(a.rdata);
                if (ip) nsIps.push({ ip, name: auth.name });
              }
            } catch (e) {}
          }
          if (nsIps.length > 0) {
            currentServers = nsIps;
            found = true;
            depth++;
            break;
          }
        }
      } catch (e) {}
    }

    if (!found && depth < chain.length - 1) {
      console.log(`${indent(depth)}  ${YELLOW}(no delegation found, trying alternate servers)${RESET}`);
    }
  }

  // Final query: get actual answer records
  console.log(`\n${indent(depth)}${'>'.repeat(4)} Final answer for: ${domain} [${opts.type || 'A'}]`);
  for (const srv of currentServers.slice(0, 2)) {
    try {
      const resp = await sendQuery(domain, opts.type || 'A', srv.ip, 53, timeout);
      if (resp.answers.length > 0) {
        console.log(`${indent(depth)}  ${srv.name} (${srv.ip}):`);
        for (const a of resp.answers) {
          const ip = ipFromRdata(a.rdata) || '?';
          console.log(`${indent(depth)}    → ${CYAN}${ip}${RESET}`);
        }
      } else {
        console.log(`${indent(depth)}  ${srv.name}: ${YELLOW}no records${RESET}`);
      }
      break;
    } catch (e) {
      console.log(`${indent(depth)}  ${srv.name}: ${RED}failed${RESET}`);
    }
  }

  console.log('');
}

module.exports = { traceDomain };