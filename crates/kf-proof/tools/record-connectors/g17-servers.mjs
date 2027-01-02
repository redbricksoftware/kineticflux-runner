#!/usr/bin/env node
/**
 * Reusable real-server container lifecycle, deterministic seeding, state
 * inspection, and TCP fault proxies for G17 Batch 1 (redis-streams, sftp).
 *
 * Containers are strictly named `kf-ext-a2-<vendor>` with `--cpus=2 --memory=1g --rm`
 * bound to `127.0.0.1`. NEVER touches user or other-agent containers.
 *
 * CLI usage (also reusable from future Rust tests):
 *   node g17-servers.mjs start <redis-streams|sftp>
 *   node g17-servers.mjs stop <redis-streams|sftp>
 *   node g17-servers.mjs seed <redis-streams|sftp> '<json-spec>'
 *   node g17-servers.mjs inspect <redis-streams|sftp>
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import module from 'node:module';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const REDIS_PORT = 26379;
export const REDIS_PASS = 'kf_redis_pass_1';
export const REDIS_CONTAINER = 'kf-ext-a2-redis';

export const SFTP_PORT = 22222;
export const SFTP_USER = 'kfuser';
export const SFTP_PASS = 'kf_sftp_pass_1';
export const SFTP_CONTAINER = 'kf-ext-a2-sftp';

export const RMQ_PORT = 25672;
export const RMQ_USER = 'kfuser';
export const RMQ_PASS = 'kf_rmq_pass_1';
export const RMQ_CONTAINER = 'kf-ext-a2-rabbitmq';

export const MONGO_PORT = 27018;
export const MONGO_USER = 'kfuser';
export const MONGO_PASS = 'kf_mongo_pass_1';
export const MONGO_DB = 'testdb';
export const MONGO_CONTAINER = 'kf-ext-a2-mongo';

export const LDAP_PORT = 20636;
export const LDAP_BASE_DN = 'dc=example,dc=org';
export const LDAP_BIND_DN = 'cn=admin,dc=example,dc=org';
export const LDAP_PASS = 'kf_ldap_pass_1';
export const LDAP_CONTAINER = 'kf-ext-a2-ldap';
export const LDAP_CERT_DIR = '/tmp/kf-a2-ldap-certs';

function docker(args, opts = {}) {
  return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts }).trim();
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForTcpBanner(port, prefix, timeoutMs = 15_000) {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) {
    const ok = await new Promise((resolve) => {
      const sock = net.createConnection({ host: '127.0.0.1', port });
      let done = false;
      const finish = (v) => { if (!done) { done = true; sock.destroy(); resolve(v); } };
      sock.setTimeout(1000, () => finish(false));
      sock.on('error', () => finish(false));
      sock.on('end', () => finish(false));
      sock.on('close', () => finish(false));
      sock.on('data', (chunk) => finish(chunk.toString('utf8').startsWith(prefix)));
    });
    if (ok) return;
    await sleep(200);
  }
  throw new Error(`Timed out waiting for TCP banner "${prefix}" on 127.0.0.1:${port}`);
}

export async function getClosedLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

export async function startDropMidwayProxy(upstreamPort, dropAfterClientChunks = 2) {
  const sockets = new Set();
  const srv = net.createServer((client) => {
    sockets.add(client);
    let clientChunks = 0;
    const upstream = net.createConnection({ host: '127.0.0.1', port: upstreamPort });
    sockets.add(upstream);
    client.on('data', (chunk) => {
      clientChunks++;
      if (clientChunks >= dropAfterClientChunks) {
        client.destroy();
        upstream.destroy();
        return;
      }
      if (!upstream.destroyed) upstream.write(chunk);
    });
    upstream.on('data', (chunk) => {
      if (!client.destroyed) client.write(chunk);
    });
    const cleanup = () => {
      if (!client.destroyed) client.destroy();
      if (!upstream.destroyed) upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    client.on('error', cleanup);
    upstream.on('error', cleanup);
    client.on('close', cleanup);
    upstream.on('close', cleanup);
  });
  await new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { srv.removeListener('error', reject); resolve(); });
  });
  return {
    port: srv.address().port,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      srv.close(() => resolve());
    }),
  };
}

export async function startHangProxy(upstreamPort, hangAfterClientChunks = 1, shouldHang = null) {
  const sockets = new Set();
  const srv = net.createServer((client) => {
    sockets.add(client);
    let clientChunks = 0;
    const upstream = net.createConnection({ host: '127.0.0.1', port: upstreamPort });
    sockets.add(upstream);
    client.on('data', (chunk) => {
      clientChunks++;
      if (shouldHang ? shouldHang(chunk, clientChunks) : clientChunks > hangAfterClientChunks) return; // stall forever until abort
      if (!upstream.destroyed) upstream.write(chunk);
    });
    upstream.on('data', (chunk) => {
      if (!client.destroyed) client.write(chunk);
    });
    const cleanup = () => {
      if (!client.destroyed) client.destroy();
      if (!upstream.destroyed) upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    client.on('error', cleanup);
    upstream.on('error', cleanup);
    client.on('close', cleanup);
    upstream.on('close', cleanup);
  });
  await new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { srv.removeListener('error', reject); resolve(); });
  });
  return {
    port: srv.address().port,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      srv.close(() => resolve());
    }),
  };
}

export async function startOversizedReplyProxy(payloadBuf) {
  const sockets = new Set();
  const srv = net.createServer((client) => {
    sockets.add(client);
    let sent = false;
    client.on('data', () => {
      if (sent) return;
      sent = true;
      client.write(payloadBuf);
    });
    client.on('error', () => { sockets.delete(client); });
    client.on('close', () => { sockets.delete(client); });
  });
  await new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { srv.removeListener('error', reject); resolve(); });
  });
  return {
    port: srv.address().port,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      srv.close(() => resolve());
    }),
  };
}

export async function startAmqpOversizedHeaderProxy(upstreamPort, fakeBodySize = 136_314_880n) {
  const sockets = new Set();
  const srv = net.createServer((client) => {
    sockets.add(client);
    const upstream = net.createConnection({ host: '127.0.0.1', port: upstreamPort });
    sockets.add(upstream);
    client.on('data', (chunk) => { if (!upstream.destroyed) upstream.write(chunk); });
    let pending = Buffer.alloc(0);
    let protocolHeaderSeen = false;
    upstream.on('data', (chunk) => {
      if (client.destroyed) return;
      if (!protocolHeaderSeen && chunk.subarray(0, 4).toString('ascii') === 'AMQP') {
        protocolHeaderSeen = true;
        client.write(chunk.subarray(0, 8));
        pending = Buffer.concat([pending, chunk.subarray(8)]);
      } else {
        pending = Buffer.concat([pending, chunk]);
      }
      while (pending.length >= 8) {
        const frameType = pending[0];
        const payloadLen = pending.readUInt32BE(3);
        const totalLen = 7 + payloadLen + 1;
        if (pending.length < totalLen) break;
        const frame = Buffer.from(pending.subarray(0, totalLen));
        pending = pending.subarray(totalLen);
        if (frameType === 2 && frame.length >= 19) {
          // Content-Header frame: rewrite 8-byte bodySize at offset 11..19 to exceed MAX_MESSAGE_BYTES (128 MiB).
          frame.writeBigUInt64BE(fakeBodySize, 11);
        }
        client.write(frame);
      }
    });
    const cleanup = () => {
      if (!client.destroyed) client.destroy();
      if (!upstream.destroyed) upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    client.on('error', cleanup);
    upstream.on('error', cleanup);
    client.on('close', cleanup);
    upstream.on('close', cleanup);
  });
  await new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { srv.removeListener('error', reject); resolve(); });
  });
  return {
    port: srv.address().port,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      srv.close(() => resolve());
    }),
  };
}

export async function startTlsFaultProxy({ mode, upstreamPort, keyPem, certPem, caPem, payloadBuf }) {
  const sockets = new Set();
  const srv = tls.createServer({ key: keyPem, cert: certPem }, (client) => {
    sockets.add(client);
    if (mode === 'oversized') {
      let sent = false;
      client.on('data', () => {
        if (sent) return;
        sent = true;
        client.write(payloadBuf);
      });
      client.on('error', () => { sockets.delete(client); });
      client.on('close', () => { sockets.delete(client); });
      return;
    }
    const upstream = tls.connect({ host: '127.0.0.1', port: upstreamPort, ca: [caPem], servername: 'g17-server.test' });
    sockets.add(upstream);
    let clientChunks = 0;
    client.on('data', (chunk) => {
      clientChunks++;
      if (mode === 'drop' && clientChunks >= 2) {
        client.destroy();
        upstream.destroy();
        return;
      }
      if (mode === 'hang' && clientChunks > 1) return;
      if (!upstream.destroyed) upstream.write(chunk);
    });
    upstream.on('data', (chunk) => { if (!client.destroyed) client.write(chunk); });
    const cleanup = () => {
      if (!client.destroyed) client.destroy();
      if (!upstream.destroyed) upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    client.on('error', cleanup);
    upstream.on('error', cleanup);
    client.on('close', cleanup);
    upstream.on('close', cleanup);
  });
  await new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { srv.removeListener('error', reject); resolve(); });
  });
  return {
    port: srv.address().port,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      srv.close(() => resolve());
    }),
  };
}

function getAmqplib() {
  const distRoot = process.env.KF_NODE_RUNNER_DIST;
  if (!distRoot) throw new Error('KF_NODE_RUNNER_DIST is required for rabbitmq seeding');
  return module.createRequire(path.join(distRoot, 'index.js'))('amqplib');
}

function rmqCtlJson(args) {
  const raw = docker(['exec', RMQ_CONTAINER, 'rabbitmqctl', ...args, '--formatter=json']);
  return raw ? JSON.parse(raw) : [];
}

function inspectRabbitMq() {
  const queues = rmqCtlJson(['list_queues', 'name', 'durable', 'messages'])
    .sort((a, b) => a.name.localeCompare(b.name));
  const exchanges = rmqCtlJson(['list_exchanges', 'name', 'type', 'durable'])
    .filter((e) => e.name !== '' && !e.name.startsWith('amq.'))
    .sort((a, b) => a.name.localeCompare(b.name));
  const bindings = rmqCtlJson(['list_bindings', 'source_name', 'destination_name', 'routing_key'])
    .filter((b) => b.source_name !== '')
    .sort((a, b) => `${a.source_name}|${a.destination_name}|${a.routing_key}`.localeCompare(`${b.source_name}|${b.destination_name}|${b.routing_key}`));
  return { exchanges, queues, bindings };
}

function mongoEval(js) {
  return docker([
    'exec', MONGO_CONTAINER, 'mongosh', '--quiet',
    '--username', MONGO_USER, '--password', MONGO_PASS,
    '--authenticationDatabase', 'admin', MONGO_DB,
    '--eval', js,
  ]);
}

function inspectMongo() {
  const raw = mongoEval('console.log(JSON.stringify(db.items.find({}).sort({_id:1}).toArray().map(d => { const o = {}; Object.keys(d).sort().forEach(k => o[k] = d[k]); return o; })))');
  return { items: JSON.parse(raw || '[]') };
}

function generateLdapCerts() {
  fs.rmSync(LDAP_CERT_DIR, { recursive: true, force: true });
  fs.mkdirSync(LDAP_CERT_DIR, { recursive: true });
  const extFile = path.join(LDAP_CERT_DIR, 'server.ext');
  fs.writeFileSync(extFile, 'subjectAltName=DNS:g17-server.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(LDAP_CERT_DIR, 'ca.key'), '-out', path.join(LDAP_CERT_DIR, 'ca.pem'), '-days', '1', '-subj', '/CN=kf-a2-test-ca'], { stdio: 'ignore' });
  execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(LDAP_CERT_DIR, 'ldap.key'), '-out', path.join(LDAP_CERT_DIR, 'ldap.csr'), '-subj', '/CN=g17-server.test'], { stdio: 'ignore' });
  execFileSync('openssl', ['x509', '-req', '-in', path.join(LDAP_CERT_DIR, 'ldap.csr'), '-CA', path.join(LDAP_CERT_DIR, 'ca.pem'), '-CAkey', path.join(LDAP_CERT_DIR, 'ca.key'), '-CAcreateserial', '-out', path.join(LDAP_CERT_DIR, 'ldap.crt'), '-days', '1', '-extfile', extFile], { stdio: 'ignore' });
  fs.chmodSync(path.join(LDAP_CERT_DIR, 'ldap.key'), 0o644);
  fs.chmodSync(path.join(LDAP_CERT_DIR, 'ldap.crt'), 0o644);
  fs.chmodSync(path.join(LDAP_CERT_DIR, 'ca.pem'), 0o644);
  return {
    caPem: fs.readFileSync(path.join(LDAP_CERT_DIR, 'ca.pem'), 'utf8'),
    keyPem: fs.readFileSync(path.join(LDAP_CERT_DIR, 'ldap.key'), 'utf8'),
    certPem: fs.readFileSync(path.join(LDAP_CERT_DIR, 'ldap.crt'), 'utf8'),
  };
}

function ldapExec(cmd, args, input) {
  return execFileSync('docker', ['exec', '-i', LDAP_CONTAINER, cmd, ...args], {
    encoding: 'utf8',
    input,
    stdio: ['pipe', 'pipe', 'pipe'],
  }).trim();
}

function inspectLdap() {
  let out = '';
  try {
    out = ldapExec('ldapsearch', [
      '-x', '-H', 'ldap://127.0.0.1:10389',
      '-D', LDAP_BIND_DN, '-w', LDAP_PASS,
      '-b', `ou=users,${LDAP_BASE_DN}`, '-LLL', '(objectClass=*)',
    ]);
  } catch {
    return { entries: [] };
  }
  const entries = [];
  for (const block of out.split(/\n\n+/)) {
    const lines = block.split('\n').map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) continue;
    let dn = '';
    const attrs = {};
    for (const line of lines) {
      const idx = line.indexOf(':');
      if (idx === -1) continue;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k.toLowerCase() === 'dn') dn = v;
      else (attrs[k] ??= []).push(v);
    }
    if (!dn) continue;
    const sortedAttrs = {};
    for (const k of Object.keys(attrs).sort()) sortedAttrs[k] = attrs[k].sort();
    entries.push({ dn, attributes: sortedAttrs });
  }
  entries.sort((a, b) => a.dn.localeCompare(b.dn));
  return { entries };
}

function redisCli(args) {
  return docker(['exec', REDIS_CONTAINER, 'redis-cli', '--no-auth-warning', '-a', REDIS_PASS, ...args]);
}

function parseRedisStreamsState() {
  const rawKeys = redisCli(['KEYS', '*']);
  const keys = rawKeys ? rawKeys.split('\n').filter(Boolean).sort() : [];
  const streams = {};
  for (const key of keys) {
    const type = redisCli(['TYPE', key]);
    if (type !== 'stream') continue;
    const raw = redisCli(['--json', 'XRANGE', key, '-', '+']);
    // redis-cli in Redis 7 may not have --json; parse --raw output reliably instead.
    void raw;
  }
  return { keys };
}

function inspectRedisStreams() {
  const rawKeys = redisCli(['--raw', 'KEYS', '*']);
  const keys = rawKeys ? rawKeys.split('\n').filter(Boolean).sort() : [];
  const streams = {};
  for (const key of keys) {
    const type = redisCli(['--raw', 'TYPE', key]);
    if (type !== 'stream') continue;
    const lua = `
      local entries = redis.call('XRANGE', KEYS[1], '-', '+')
      local out = {}
      for i, e in ipairs(entries) do
        local fields = {}
        for j = 1, #e[2], 2 do
          fields[e[2][j]] = e[2][j + 1]
        end
        out[i] = { id = e[1], fields = fields }
      end
      return cjson.encode(out)
    `;
    const jsonStr = redisCli(['--raw', 'EVAL', lua, '1', key]);
    const parsed = JSON.parse(jsonStr);
    // Normalize object key ordering deterministically.
    streams[key] = parsed.map((e) => {
      const sortedFields = {};
      for (const fk of Object.keys(e.fields || {}).sort()) sortedFields[fk] = e.fields[fk];
      return { id: e.id, fields: sortedFields };
    });
  }
  return { streams };
}

function inspectSftpUpload() {
  const script = `
    set -eu
    cd /home/${SFTP_USER}/upload
    find . -mindepth 1 | sort | while IFS= read -r p; do
      rel="\${p#./}"
      if [ -d "$p" ]; then
        printf 'D\\t%s\\t0\\t\\n' "$rel"
      elif [ -f "$p" ]; then
        sz="$(wc -c < "$p" | tr -d ' ')"
        if [ "$sz" -le 1048576 ]; then
          sha="$(sha256sum "$p" | awk '{print $1}')"
        else
          sha="SKIPPED_LARGE"
        fi
        printf 'F\\t%s\\t%s\\t%s\\n' "$rel" "$sz" "$sha"
      fi
    done
  `;
  const out = docker(['exec', SFTP_CONTAINER, 'sh', '-c', script]);
  const entries = out
    ? out.split('\n').filter(Boolean).map((line) => {
        const [kind, relPath, sizeStr, sha256] = line.split('\t');
        return {
          path: relPath,
          type: kind === 'D' ? 'dir' : 'file',
          size: Number(sizeStr),
          ...(kind === 'F' ? { sha256 } : {}),
        };
      })
    : [];
  return { entries };
}

export async function startServer(vendor) {
  if (vendor === 'redis-streams') {
    try { docker(['rm', '-f', REDIS_CONTAINER]); } catch { /* not present */ }
    docker([
      'run', '-d', '--rm',
      '--name', REDIS_CONTAINER,
      '--cpus=2', '--memory=1g',
      '-p', `127.0.0.1:${REDIS_PORT}:6379`,
      'redis:7-alpine',
      'redis-server', '--requirepass', REDIS_PASS,
    ]);
    for (let i = 0; i < 60; i++) {
      try {
        if (redisCli(['PING']) === 'PONG') return { vendor, host: '127.0.0.1', port: REDIS_PORT };
      } catch { /* retrying */ }
      await sleep(200);
    }
    throw new Error('Redis container did not become ready');
  }

  if (vendor === 'sftp') {
    try { docker(['rm', '-f', SFTP_CONTAINER]); } catch { /* not present */ }
    docker([
      'run', '-d', '--rm',
      '--name', SFTP_CONTAINER,
      '--cpus=2', '--memory=1g',
      '-p', `127.0.0.1:${SFTP_PORT}:22`,
      'atmoz/sftp:latest',
      `${SFTP_USER}:${SFTP_PASS}:::upload`,
    ]);
    await waitForTcpBanner(SFTP_PORT, 'SSH-2.0-');
    // Extract real ED25519 SHA256 fingerprint for host-key pinning.
    const fpLine = docker(['exec', SFTP_CONTAINER, 'ssh-keygen', '-lf', '/etc/ssh/ssh_host_ed25519_key.pub', '-E', 'sha256']);
    const fpMatch = fpLine.match(/(SHA256:[A-Za-z0-9+/=]+)/);
    if (!fpMatch) throw new Error(`Could not parse SFTP host key fingerprint from: ${fpLine}`);
    return {
      vendor,
      host: '127.0.0.1',
      port: SFTP_PORT,
      hostKeyFingerprint: fpMatch[1],
    };
  }

  if (vendor === 'rabbitmq') {
    try { docker(['rm', '-f', RMQ_CONTAINER]); } catch { /* not present */ }
    docker([
      'run', '-d', '--rm',
      '--name', RMQ_CONTAINER,
      '--cpus=2', '--memory=1g',
      '-p', `127.0.0.1:${RMQ_PORT}:5672`,
      '-e', `RABBITMQ_DEFAULT_USER=${RMQ_USER}`,
      '-e', `RABBITMQ_DEFAULT_PASS=${RMQ_PASS}`,
      'rabbitmq:4-alpine',
    ]);
    await waitForTcpBanner(RMQ_PORT, 'AMQP', 30_000).catch(() => {});
    for (let i = 0; i < 60; i++) {
      try {
        docker(['exec', RMQ_CONTAINER, 'rabbitmq-diagnostics', '-q', 'check_running']);
        return { vendor, host: '127.0.0.1', port: RMQ_PORT };
      } catch { /* retrying */ }
      await sleep(500);
    }
    throw new Error('RabbitMQ container did not become ready');
  }

  if (vendor === 'mongodb') {
    try { docker(['rm', '-f', MONGO_CONTAINER]); } catch { /* not present */ }
    docker([
      'run', '-d', '--rm',
      '--name', MONGO_CONTAINER,
      '--cpus=2', '--memory=1g',
      '-p', `127.0.0.1:${MONGO_PORT}:27017`,
      '-e', `MONGO_INITDB_ROOT_USERNAME=${MONGO_USER}`,
      '-e', `MONGO_INITDB_ROOT_PASSWORD=${MONGO_PASS}`,
      'mongo:7',
    ]);
    for (let i = 0; i < 60; i++) {
      try {
        if (mongoEval('console.log(db.runCommand({ ping: 1 }).ok)') === '1') {
          return { vendor, host: '127.0.0.1', port: MONGO_PORT };
        }
      } catch { /* retrying */ }
      await sleep(400);
    }
    throw new Error('MongoDB container did not become ready');
  }

  if (vendor === 'ldap') {
    try { docker(['rm', '-f', LDAP_CONTAINER]); } catch { /* not present */ }
    generateLdapCerts();
    docker([
      'run', '-d', '--rm',
      '--name', LDAP_CONTAINER,
      '--cpus=2', '--memory=1g',
      '-p', `127.0.0.1:${LDAP_PORT}:10636`,
      '-v', `${LDAP_CERT_DIR}:/certs:ro`,
      '-e', `LDAP_DOMAIN=example.org`,
      '-e', `LDAP_ORGANISATION=Example Org`,
      '-e', `LDAP_BINDDN=${LDAP_BIND_DN}`,
      '-e', `LDAP_SECRET=${LDAP_PASS}`,
      '-e', 'LDAP_CA_CERT=/certs/ca.pem',
      '-e', 'LDAP_SSL_CERT=/certs/ldap.crt',
      '-e', 'LDAP_SSL_KEY=/certs/ldap.key',
      'ghcr.io/rroemhild/docker-test-openldap:latest',
    ]);
    for (let i = 0; i < 60; i++) {
      try {
        ldapExec('ldapsearch', ['-x', '-H', 'ldap://127.0.0.1:10389', '-D', LDAP_BIND_DN, '-w', LDAP_PASS, '-b', LDAP_BASE_DN, '-s', 'base', '(objectClass=*)']);
        // docker-test-openldap's tls.ldif hardcodes /etc/ldap/ssl/ldap.{crt,key}; apply /certs/* directly via ldapi.
        ldapExec('ldapmodify', ['-Y', 'EXTERNAL', '-H', 'ldapi:///'], [
          'dn: cn=config',
          'changetype: modify',
          'replace: olcTLSCACertificateFile',
          'olcTLSCACertificateFile: /certs/ca.pem',
          '-',
          'replace: olcTLSCertificateFile',
          'olcTLSCertificateFile: /certs/ldap.crt',
          '-',
          'replace: olcTLSCertificateKeyFile',
          'olcTLSCertificateKeyFile: /certs/ldap.key',
          '-',
          'replace: olcTLSVerifyClient',
          'olcTLSVerifyClient: never',
          '',
        ].join('\n'));
        return { vendor, host: '127.0.0.1', port: LDAP_PORT, certDir: LDAP_CERT_DIR };
      } catch { /* retrying */ }
      await sleep(500);
    }
    throw new Error('LDAP container did not become ready');
  }

  throw new Error(`Unsupported vendor in g17-servers.mjs: ${vendor}`);
}

export async function stopServer(vendor) {
  const map = {
    'redis-streams': REDIS_CONTAINER,
    sftp: SFTP_CONTAINER,
    rabbitmq: RMQ_CONTAINER,
    mongodb: MONGO_CONTAINER,
    ldap: LDAP_CONTAINER,
  };
  const name = map[vendor];
  if (!name) throw new Error(`Unsupported vendor: ${vendor}`);
  try { docker(['rm', '-f', name]); } catch { /* already gone */ }
  if (vendor === 'ldap') fs.rmSync(LDAP_CERT_DIR, { recursive: true, force: true });
}

export async function seedState(vendor, spec = {}) {
  if (vendor === 'redis-streams') {
    redisCli(['FLUSHDB']);
    for (const [stream, entries] of Object.entries(spec.streams ?? {})) {
      for (const entry of entries) {
        const kv = [];
        for (const [k, v] of Object.entries(entry.fields)) kv.push(k, String(v));
        redisCli(['XADD', stream, entry.id, ...kv]);
      }
    }
    return;
  }

  if (vendor === 'sftp') {
    const base = `/home/${SFTP_USER}/upload`;
    const cmds = [
      'set -eu',
      `mkdir -p "${base}"`,
      `find "${base}" -mindepth 1 -delete`,
    ];
    for (const d of spec.dirs ?? []) {
      cmds.push(`mkdir -p "${base}/${d}"`);
    }
    for (const f of spec.files ?? []) {
      const target = `${base}/${f.path}`;
      const dir = target.slice(0, target.lastIndexOf('/'));
      cmds.push(`mkdir -p "${dir}"`);
      if (f.sparseSize) {
        cmds.push(`truncate -s ${Number(f.sparseSize)} "${target}"`);
      } else {
        const b64 = Buffer.from(f.content ?? '', 'utf8').toString('base64');
        cmds.push(`printf '%s' '${b64}' | base64 -d > "${target}"`);
      }
      cmds.push(`touch -t 202601010000.00 "${target}"`);
    }
    for (const d of spec.dirs ?? []) {
      cmds.push(`touch -t 202601010000.00 "${base}/${d}"`);
    }
    cmds.push(`chown -R ${SFTP_USER} "${base}"`);
    docker(['exec', SFTP_CONTAINER, 'sh', '-c', cmds.join(' && ')]);
    return;
  }

  if (vendor === 'rabbitmq') {
    const amqplib = getAmqplib();
    const conn = await amqplib.connect(`amqp://${RMQ_USER}:${RMQ_PASS}@127.0.0.1:${RMQ_PORT}/`);
    try {
      const ch = await conn.createChannel();
      for (const q of ['q-1', 'q-2', 'q-new']) {
        try { await ch.deleteQueue(q); } catch { /* ignore */ }
      }
      for (const ex of ['ex-1', 'ex-new']) {
        try { await ch.deleteExchange(ex); } catch { /* ignore */ }
      }
      for (const ex of spec.exchanges ?? []) {
        await ch.assertExchange(ex.name, ex.type || 'direct', { durable: ex.durable ?? true, autoDelete: false });
      }
      for (const q of spec.queues ?? []) {
        await ch.assertQueue(q.name, { durable: q.durable ?? true, autoDelete: false });
      }
      for (const b of spec.bindings ?? []) {
        await ch.bindQueue(b.queue, b.exchange, b.routingKey ?? '');
      }
      for (const m of spec.messages ?? []) {
        ch.sendToQueue(m.queue, Buffer.from(m.body, 'utf8'), { contentType: 'application/json', persistent: true });
      }
      await ch.close();
    } finally {
      await conn.close();
    }
    return;
  }

  if (vendor === 'mongodb') {
    const docs = spec.items ?? [];
    mongoEval(`db.items.drop(); ${docs.length ? `db.items.insertMany(${JSON.stringify(docs)});` : ''}`);
    return;
  }

  if (vendor === 'ldap') {
    try {
      ldapExec('ldapdelete', ['-x', '-H', 'ldap://127.0.0.1:10389', '-D', LDAP_BIND_DN, '-w', LDAP_PASS, '-r', `ou=users,${LDAP_BASE_DN}`]);
    } catch { /* may not exist */ }
    const lines = [
      `dn: ou=users,${LDAP_BASE_DN}`,
      'objectClass: organizationalUnit',
      'ou: users',
      '',
    ];
    for (const u of spec.users ?? []) {
      lines.push(
        `dn: cn=${u.cn},ou=users,${LDAP_BASE_DN}`,
        'objectClass: inetOrgPerson',
        `cn: ${u.cn}`,
        `sn: ${u.sn}`,
        ...(u.mail ? [`mail: ${u.mail}`] : []),
        '',
      );
    }
    ldapExec('ldapadd', ['-x', '-H', 'ldap://127.0.0.1:10389', '-D', LDAP_BIND_DN, '-w', LDAP_PASS], lines.join('\n') + '\n');
    return;
  }

  throw new Error(`Unsupported vendor: ${vendor}`);
}

export async function inspectState(vendor) {
  if (vendor === 'redis-streams') return inspectRedisStreams();
  if (vendor === 'sftp') return inspectSftpUpload();
  if (vendor === 'rabbitmq') return inspectRabbitMq();
  if (vendor === 'mongodb') return inspectMongo();
  if (vendor === 'ldap') return inspectLdap();
  throw new Error(`Unsupported vendor: ${vendor}`);
}

void parseRedisStreamsState;
void crypto;

// CLI entrypoint for reuse by Rust tests.
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [, , cmd, vendor, rawSpec] = process.argv;
  (async () => {
    if (cmd === 'start') console.log(JSON.stringify(await startServer(vendor)));
    else if (cmd === 'stop') await stopServer(vendor);
    else if (cmd === 'seed') await seedState(vendor, rawSpec ? JSON.parse(rawSpec) : {});
    else if (cmd === 'inspect') console.log(JSON.stringify(await inspectState(vendor), null, 2));
    else throw new Error('Usage: g17-servers.mjs <start|stop|seed|inspect> <redis-streams|sftp> [json-spec]');
  })().catch((err) => {
    console.error(err?.stack || String(err));
    process.exit(1);
  });
}
