import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { finishCaseRecording, installHooks, resetCaseDeterminism } from './core-step-hooks.mjs';
import { nodeRunnerDist } from './node-runner.mjs';

const distRoot = nodeRunnerDist;

// MUST install hooks BEFORE any dynamic import from runner/dist.
await installHooks(distRoot);

const load = (rel) => import(pathToFileURL(path.join(distRoot, rel)).href);

const rawInput = await new Promise((resolve, reject) => {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (c) => (buf += c));
  process.stdin.on('end', () => resolve(buf));
  process.stdin.on('error', reject);
});

const parsedInput = JSON.parse(rawInput);

const componentMap = {
  'kineticflux.create_file': ['components/create-file/create-file.component.js', 'CreateFileComponent'],
  'kineticflux.record_artifact': ['components/record-artifact/record-artifact.component.js', 'RecordArtifactComponent'],
  'core.xml-parse': ['components/xml-parse/xml-parse.component.js', 'XmlParseComponent'],
  'core.file-download': ['components/file-download/file-download.component.js', 'FileDownloadComponent'],
  'core.file-upload': ['components/file-upload/file-upload.component.js', 'FileUploadComponent'],
  'core.api-poller': ['components/api-poller/api-poller.component.js', 'ApiPollerComponent'],
  'core.vector-search': ['components/vector-search/vector-search.component.js', 'VectorSearchComponent'],
  'core.discord-message': ['components/discord-message/discord-message.component.js', 'DiscordMessageComponent'],
  'core.sendgrid-send-email': ['components/sendgrid-send-email/sendgrid-send-email.component.js', 'SendgridSendEmailComponent'],
  'core.sms-send': ['components/sms-send/sms-send.component.js', 'SmsSendComponent'],
  'core.smtp-send-email': ['components/smtp-send-email/smtp-send-email.component.js', 'SmtpSendEmailComponent'],
  'generic.webhook_trigger': ['triggers/webhook/webhook.trigger.js', 'WebhookTrigger'],
  'generic.manual_trigger': ['triggers/manual/manual.trigger.js', 'ManualTrigger'],
  'generic.schedule_trigger': ['triggers/schedule/schedule.trigger.js', 'ScheduleTrigger'],
  'generic.flow_input_trigger': ['triggers/flow-input/flow-input.trigger.js', 'FlowInputTrigger'],
};

const { NoopArtifactStore } = await load('engine/artifactStore.js');

const decodeFile = (v) => {
  if (v && typeof v === 'object' && v.handleType === 'file' && typeof v.bytes === 'string') {
    return { ...v, bytes: Buffer.from(v.bytes, 'base64') };
  }
  return v;
};

const encodeOut = (v) => {
  if (v && typeof v === 'object' && v.handleType === 'file' && (Buffer.isBuffer(v.bytes) || v.bytes instanceof Uint8Array)) {
    return { ...v, bytes: Buffer.from(v.bytes).toString('base64') };
  }
  if (Array.isArray(v)) return v.map(encodeOut);
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = encodeOut(val);
    return out;
  }
  return v;
};

const loadedCache = new Map();
async function getComp(name) {
  let cls = loadedCache.get(name);
  if (!cls) {
    const entry = componentMap[name];
    if (!entry) throw new Error(`Unknown component in hooked harness: ${name}`);
    const mod = await load(entry[0]);
    cls = mod[entry[1]];
    loadedCache.set(name, cls);
  }
  return cls;
}

function prepareInputs(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
  const out = { ...raw };
  if ('file' in out && out.file !== undefined) out.file = decodeFile(out.file);
  if (Array.isArray(out.attachments)) {
    out.attachments = out.attachments.map((a) => {
      if (!a || typeof a !== 'object') return a;
      return {
        ...a,
        content: typeof a.content === 'string'
          ? Buffer.from(a.content, 'base64')
          : Array.isArray(a.content)
            ? new Uint8Array(a.content)
            : a.content,
      };
    });
  }
  return out;
}

function formatZodPath(pathArr) {
  if (!Array.isArray(pathArr) || pathArr.length === 0) return '';
  let out = '';
  for (const seg of pathArr) {
    if (typeof seg === 'number') out += `[${seg}]`;
    else out += out.length > 0 ? `.${String(seg)}` : String(seg);
  }
  return out;
}

function formatErrorObj(err) {
  const isZod = Boolean(err && Array.isArray(err.issues) && err.issues.length > 0);
  const firstZodPath = isZod ? formatZodPath(err.issues[0].path) : null;
  const firstZodMessage = isZod ? String(err.issues[0].message) : null;
  return {
    type: err instanceof Error ? err.name : typeof err,
    message: err instanceof Error ? err.message : String(err),
    code: err?.code ?? null,
    retryable: typeof err?.retryable === 'boolean' ? err.retryable : null,
    retryAfterMs: typeof err?.retryAfterMs === 'number' ? err.retryAfterMs : null,
    repeatUnsafe: Boolean(err?.repeatUnsafe),
    firstZodPath,
    firstZodMessage,
  };
}

async function runOne(spec) {
  const {
    name = 'case',
    component,
    kind = 'odd',
    inputs,
    creds = {},
    preparedAnswers = [],
    allowLocalTcp = false,
    organizationId = 'org-parity',
    flowRunId = 'run-parity',
    vertexId = 'v1',
    actorUserId = undefined,
    hasArtifactStore = false,
    abortAfterMs = null,
    preAbort = false,
    skipSchema = false,
  } = spec;

  const CompClass = await getComp(component);
  const comp = new CompClass();

  const artifactStore = hasArtifactStore
    ? {
        write: async (dest, bytes, meta) => {
          if (meta?.signal?.aborted) {
            throw new Error('RecordArtifact cancelled: run aborted');
          }
          return {
            destinationRef: { bucketKey: dest.bucketKey, connectorInstanceId: dest.connectorInstanceId },
            sizeBytes: bytes.length,
            checksum: 'node-checksum',
          };
        },
      }
    : new NoopArtifactStore();

  const ac = new AbortController();
  let timer = null;
  if (preAbort) {
    ac.abort(new Error('cancelled by test'));
  } else if (abortAfterMs !== null) {
    timer = setTimeout(() => ac.abort(new Error('cancelled by test')), abortAfterMs);
  }

  const recorded = [];
  const makeCtx = (inp, org) => ({
    flowRunId,
    organizationId: org,
    vertexId,
    actorUserId,
    inputs: inp,
    signal: ac.signal,
    emit: () => {},
    artifactStore,
    recordArtifact: (rec) => {
      const id = `ph-${recorded.length + 1}`;
      recorded.push({ id, rec });
      return id;
    },
    connectorInstanceResolver: async (id) => {
      if (!Object.prototype.hasOwnProperty.call(creds, id)) {
        throw new Error(`ConnectorInstance '${id}' not found`);
      }
      const c = creds[id];
      if (!c || typeof c !== 'object') {
        throw new Error(`ConnectorInstance '${id}' has invalid credentials`);
      }
      if ('vendor' in c && c.vendor !== undefined) {
        return { vendor: c.vendor, authType: c.authType, creds: c.creds ?? {} };
      }
      return { authType: c.authType, creds: c.creds ?? {} };
    },
  });

  resetCaseDeterminism(`${component}::${name}`, preparedAnswers, { allowLocalTcp });
  let outcome;
  try {
    const prepared = prepareInputs(inputs);
    if (!skipSchema && CompClass.inputSchema) {
      const check = CompClass.inputSchema.safeParse(prepared);
      if (!check.success) throw check.error;
    }
    const out = await comp.build(makeCtx(prepared, organizationId));
    outcome = { ok: true, output: encodeOut(out), recordedCount: recorded.length };
  } catch (err) {
    outcome = { ok: false, error: formatErrorObj(err) };
  } finally {
    if (timer) clearTimeout(timer);
  }

  const { requests, fatalError, unusedAnswers } = finishCaseRecording();
  if (fatalError) {
    return {
      ok: false,
      fatalError: fatalError.message,
      requests,
      unusedAnswers,
      error: formatErrorObj(fatalError),
    };
  }
  if (kind === 'ordinary' && !outcome.ok) {
    return {
      ...outcome,
      ordinaryFailed: true,
      requests,
      unusedAnswers,
    };
  }
  return { ...outcome, requests, unusedAnswers };
}

if (Array.isArray(parsedInput)) {
  const results = [];
  for (const item of parsedInput) results.push(await runOne(item));
  process.stdout.write(JSON.stringify(results));
} else {
  const result = await runOne(parsedInput);
  process.stdout.write(JSON.stringify(result));
}
