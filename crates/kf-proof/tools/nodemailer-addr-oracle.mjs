import { createRequire } from 'node:module';

const req = createRequire(process.env.KF_NODE_RUNNER_DIST + '/../package.json');
const nodemailer = req('nodemailer');

const transport = nodemailer.createTransport({
  streamTransport: true,
  buffer: true,
  newline: 'windows',
});

const rawInput = await new Promise((resolve, reject) => {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (c) => (buf += c));
  process.stdin.on('end', () => resolve(buf));
  process.stdin.on('error', reject);
});

const cases = JSON.parse(rawInput);

function unfoldHeader(block, key) {
  const lines = block.split('\r\n');
  const out = [];
  let cur = null;
  for (const line of lines) {
    if (/^[ \t]/.test(line) && cur !== null) {
      cur += ' ' + line.trim();
    } else {
      if (cur !== null) out.push(cur);
      cur = line;
    }
  }
  if (cur !== null) out.push(cur);
  const prefix = key.toLowerCase() + ':';
  const hit = out.find((l) => l.toLowerCase().startsWith(prefix));
  return hit ? hit.slice(prefix.length).trim() : null;
}

const results = [];
for (const c of cases) {
  try {
    const mail = {
      from: c.from,
      to: c.to,
      subject: 's',
      text: 'b',
    };
    if (c.cc !== undefined && c.cc !== null) mail.cc = c.cc;
    if (c.bcc !== undefined && c.bcc !== null) mail.bcc = c.bcc;
    if (c.replyTo !== undefined && c.replyTo !== null) mail.replyTo = c.replyTo;
    const info = await transport.sendMail(mail);
    const hdrBlock = info.message.toString('utf8').split('\r\n\r\n')[0];
    results.push({
      ok: true,
      envelope: info.envelope,
      fromHeader: unfoldHeader(hdrBlock, 'From'),
      toHeader: unfoldHeader(hdrBlock, 'To'),
      ccHeader: unfoldHeader(hdrBlock, 'Cc'),
      replyToHeader: unfoldHeader(hdrBlock, 'Reply-To'),
    });
  } catch (err) {
    results.push({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

process.stdout.write(JSON.stringify(results));
