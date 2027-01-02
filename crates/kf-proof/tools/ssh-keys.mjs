// Invented private keys in every format that Node writes, and what `ssh2` of the Node runner reads from them.
// Gives [{name, pem, passphrase, key | error}], where key is the public half.
import path from 'node:path';
import { createRequire } from 'node:module';
import { generateKeyPairSync } from 'node:crypto';

const require = createRequire(path.join(process.env.KF_NODE_RUNNER_DIST, '../package.json'));
const { utils } = require('ssh2');
const results = [];
function add(name, pem, passphrase) {
  const key = utils.parseKey(pem, passphrase);
  results.push({ name, pem, passphrase, ...(key instanceof Error ? { error: key.message } : { key: `${key.type} ${key.getPublicSSH().toString('base64')}` }) });
}
const keys = [['RSA', 'pkcs1', generateKeyPairSync('rsa', { modulusLength: 2048 })]];
for (const namedCurve of ['prime256v1', 'secp384r1', 'secp521r1']) keys.push([namedCurve, 'sec1', generateKeyPairSync('ec', { namedCurve })]);
for (const [name, type, { privateKey }] of keys) {
  const plain = privateKey.export({ type, format: 'pem' });
  add(`${name} open`, plain);
  add(`${name} open, passphrase given`, plain, 'not needed');
  add(`${name} open, CRLF and spaces around`, `\n${plain.replaceAll('\n', '\r\n')}\n`.trim());
  for (const cipher of ['aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc', 'des-ede3-cbc']) {
    const pem = privateKey.export({ type, format: 'pem', cipher, passphrase: 'pass wörd' });
    add(`${name} ${cipher}`, pem, 'pass wörd');
    add(`${name} ${cipher}, wrong`, pem, 'wrong');
    add(`${name} ${cipher}, none`, pem);
  }
}
const dsa = generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 }).privateKey;
add('camellia', keys[0][2].privateKey.export({ type: 'pkcs1', format: 'pem', cipher: 'camellia-128-cbc', passphrase: 'x' }), 'x');
results.push({ name: 'DSA', pem: `-----BEGIN DSA PRIVATE KEY-----\n${dsa.export({ type: 'pkcs8', format: 'der' }).toString('base64')}\n-----END DSA PRIVATE KEY-----`, error: 'DSA' });
console.log(JSON.stringify(results));
