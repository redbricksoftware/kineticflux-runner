#!/usr/bin/env node
/**
 * Export Zod v4 inputSchema definitions and Node-verified comparison inputs
 * for all 920 components in runner/dist.
 *
 * Usage:
 *   node crates/kf-proof/tools/export-input-schemas.mjs [options]
 *
 * Options:
 *   --runner-dist <dir>   Default: KF_NODE_RUNNER_DIST
 *   --runner-src <dir>    Default: src beside it
 *   --out-dir <dir>       Default: crates/kf-proof/recordings/input-schemas
 *   --self-test           Run built-in verification checks on exported files
 */

import {
  createHash,
} from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_RUNNER_DIST = nodeRunnerDist;
const DEFAULT_RUNNER_SRC = join(nodeRunnerDist, '../src');
const DEFAULT_OUT_DIR = resolve(__dirname, '../recordings/input-schemas');
const SAMPLE_UUID = '01950000-0000-7000-8000-000000000001';
const MAX_STRING_BOUNDARY = 4096;
const MAX_ARRAY_BOUNDARY = 200;

function parseArgs(argv) {
  const opts = {
    runnerDist: DEFAULT_RUNNER_DIST,
    runnerSrc: DEFAULT_RUNNER_SRC,
    outDir: DEFAULT_OUT_DIR,
    selfTest: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--runner-dist') opts.runnerDist = resolve(argv[++i]);
    else if (a === '--runner-src') opts.runnerSrc = resolve(argv[++i]);
    else if (a === '--out-dir') opts.outDir = resolve(argv[++i]);
    else if (a === '--self-test') opts.selfTest = true;
    else throw new Error(`Unknown flag: ${a}`);
  }
  return opts;
}

function walkFiles(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts') && !entry.name.endsWith('.test.ts') && !entry.name.endsWith('.spec.ts')) {
      out.push(full);
    }
  }
  return out;
}

function indexRunnerSources(runnerSrc) {
  const files = walkFiles(runnerSrc).sort();
  const byComponentId = new Map();
  const fileLines = new Map();
  const helperLines = [];

  for (const file of files) {
    const rel = 'src/' + relative(runnerSrc, file).replace(/\\/g, '/');
    const text = readFileSync(file, 'utf8');
    const lines = text.split('\n');
    fileLines.set(rel, lines);

    // Detect componentId declared in component file: vendor =/'...' and componentName =/'...'
    const vendorMatch = text.match(/\bvendor\s*[:=]\s*['"]([^'"]+)['"]/);
    const nameMatch = text.match(/\bcomponentName\s*[:=]\s*['"]([^'"]+)['"]/);
    if (vendorMatch && nameMatch) {
      byComponentId.set(`${vendorMatch[1]}.${nameMatch[1]}`, rel);
    }

    // Track shared helpers
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i];
      if (/export\s+function\s+(parseTextList|isBase64|blankIsMissing)/.test(ln)
          || /function\s+(parseJsonText|parseAssignees)/.test(ln)
          || /z\.instanceof\(/.test(ln)
          || /z\.custom\(/.test(ln)
          || /blankIsMissing/.test(ln)
          || /\.superRefine\(/.test(ln)
          || /\.refine\(/.test(ln)
          || /\.transform\(/.test(ln)
          || /z\.preprocess\(/.test(ln)) {
        helperLines.push({ rel, line: i + 1, text: ln.trim() });
      }
    }
  }
  return { byComponentId, fileLines, helperLines };
}

function findLineInFile(fileLines, rel, regex) {
  const lines = fileLines.get(rel);
  if (!lines) return null;
  for (let i = 0; i < lines.length; i += 1) {
    if (regex.test(lines[i])) return `${rel}:${i + 1}`;
  }
  return null;
}

function findLineGlobal(fileLines, regex) {
  for (const [rel, lines] of fileLines.entries()) {
    for (let i = 0; i < lines.length; i += 1) {
      if (regex.test(lines[i])) return `${rel}:${i + 1}`;
    }
  }
  return null;
}

function resolveByHandSource(srcIndex, compId, entry) {
  const { byComponentId, fileLines } = srcIndex;
  const rel = byComponentId.get(compId);
  const sig = entry.signature ?? '';

  if (entry.kind === 'custom') {
    if (sig.includes('instanceof')) {
      if (rel) {
        const direct = findLineInFile(fileLines, rel, /z\.instanceof\(/);
        if (direct) return direct;
        if (/fileHandleSchema/i.test(fileLines.get(rel).join('\n'))) {
          const shared = findLineInFile(fileLines, 'src/components/shared/fileHandleSchema.ts', /z\.instanceof\(/);
          if (shared) return shared;
        }
      }
      return findLineInFile(fileLines, 'src/components/shared/fileHandleSchema.ts', /z\.instanceof\(/)
        ?? 'unresolved';
    }
    if (rel) {
      const hit = findLineInFile(fileLines, rel, /z\.custom\b/);
      if (hit) return hit;
    }
    return findLineGlobal(fileLines, /z\.custom\b/) ?? 'unresolved';
  }

  if (entry.kind === 'superRefine') {
    if (rel) {
      const hit = findLineInFile(fileLines, rel, /\.superRefine\(/);
      if (hit) return hit;
    }
    return 'unresolved';
  }

  if (entry.kind === 'refine') {
    if (sig.includes('isBase64')) {
      return findLineInFile(fileLines, 'src/connectors/ldap/_shared.ts', /export\s+function\s+isBase64/)
        ?? (rel && findLineInFile(fileLines, rel, /isBase64/))
        ?? 'unresolved';
    }
    if (entry.message && rel) {
      const snippet = entry.message.slice(0, 24).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const hit = findLineInFile(fileLines, rel, new RegExp(snippet));
      if (hit) return hit;
    }
    if (rel) {
      const hit = findLineInFile(fileLines, rel, /\.refine\(/);
      if (hit) return hit;
    }
    return 'unresolved';
  }

  if (entry.kind === 'transform') {
    if (sig.includes("value.trim() === '' ? undefined : value")) {
      return findLineInFile(fileLines, 'src/connectors/_blankText.ts', /value\.trim\(\)\s*===\s*''\s*\?\s*undefined/)
        ?? (rel && findLineInFile(fileLines, rel, /value\.trim\(\)\s*===\s*''\s*\?\s*undefined/))
        ?? 'unresolved';
    }
    if (sig.includes('parseTextList')) {
      return findLineInFile(fileLines, 'src/connectors/_textList.ts', /export\s+function\s+parseTextList/)
        ?? 'unresolved';
    }
    if (sig.includes('parseJsonText')) {
      return (rel && findLineInFile(fileLines, rel, /function\s+parseJsonText/)) ?? 'unresolved';
    }
    if (sig.includes('parseAssignees')) {
      return (rel && findLineInFile(fileLines, rel, /function\s+parseAssignees/)) ?? 'unresolved';
    }
    if (sig.includes('data_source')) {
      return (rel && findLineInFile(fileLines, rel, /data_source/)) ?? 'unresolved';
    }
    if (sig.includes('$base64') || sig.includes('Uint8Array')) {
      return (rel && findLineInFile(fileLines, rel, /\$base64|Uint8Array/)) ?? 'unresolved';
    }
    if (rel) {
      const hit = findLineInFile(fileLines, rel, /\.transform\(|z\.preprocess\(/);
      if (hit) return hit;
    }
    return 'unresolved';
  }

  return 'unresolved';
}

function canonicalSignature(entry) {
  const sig = entry.signature ?? '';
  if (entry.kind === 'custom' && sig.includes('instanceof')) return '(data) => data instanceof cls';
  if (entry.kind === 'custom' && sig === '() => true') return 'z.custom<FileHandle>()';
  if (entry.kind === 'transform' && sig.includes("value.trim() === '' ? undefined : value")) return 'blankIsMissing (empty string -> undefined)';
  if (entry.kind === 'transform' && sig.includes('parseTextList')) return 'parseTextList (string JSON/CSV -> string[])';
  if (entry.kind === 'transform' && sig.includes('parseJsonText')) return 'parseJsonText (JSON string -> object/undefined)';
  if (entry.kind === 'transform' && sig.includes('parseAssignees')) return 'parseAssignees (string -> number[] | undefined)';
  if (entry.kind === 'transform' && sig.includes('data_source')) return "notion filter 'database' -> 'data_source'";
  if (entry.kind === 'transform' && sig.includes('$base64')) return 'ldap value preprocess (Uint8Array/bigint -> $base64/string)';
  if (entry.kind === 'refine' && sig.includes('isBase64')) return 'isBase64';
  if (entry.kind === 'superRefine') return `superRefine(${entry.message ?? 'multi-field'})`;
  return sig.slice(0, 120);
}

function extractErrorMsg(errField) {
  if (!errField) return null;
  if (typeof errField === 'string') return errField;
  if (typeof errField === 'function') {
    try {
      const out = errField({});
      if (typeof out === 'string') return out;
      if (out && typeof out === 'object' && typeof out.error === 'string') return out.error;
      if (out && typeof out === 'object' && typeof out.message === 'string') return out.message;
    } catch {
      // ignore dynamic error builders that read issue fields
    }
  }
  return null;
}

function zodDefaultError(node) {
  const errs = {};
  switch (node.kind) {
    case 'string':
      errs.type = 'Invalid input: expected string, received <type>';
      if (node.minLength != null) errs.minLength = `Too small: expected string to have >=${node.minLength} characters`;
      if (node.maxLength != null) errs.maxLength = `Too big: expected string to have <=${node.maxLength} characters`;
      if (node.exactLength != null) errs.exactLength = `Too small/big: expected string to have ${node.exactLength} characters`;
      if (node.format === 'uuid') errs.format = 'Invalid UUID';
      else if (node.format === 'url') errs.format = 'Invalid URL';
      else if (node.format === 'email') errs.format = 'Invalid email address';
      else if (node.format === 'datetime') errs.format = 'Invalid ISO datetime';
      else if (node.format === 'regex' && node.pattern) errs.format = `Invalid string: must match pattern /${node.pattern.source}/${node.pattern.flags}`;
      break;
    case 'number':
      errs.type = node.coerce ? 'Invalid input: expected number, received NaN' : 'Invalid input: expected number, received <type>';
      if (node.int) errs.int = 'Invalid input: expected int, received number';
      if (node.min) errs.min = `Too small: expected number to be ${node.min.inclusive ? '>=' : '>'}${node.min.value}`;
      if (node.max) errs.max = `Too big: expected number to be ${node.max.inclusive ? '<=' : '<'}${node.max.value}`;
      break;
    case 'boolean':
      errs.type = 'Invalid input: expected boolean, received <type>';
      break;
    case 'enum':
      errs.enum = `Invalid option: expected one of ${node.values.map((v) => JSON.stringify(v)).join('|')}`;
      break;
    case 'literal':
      errs.literal = `Invalid input: expected ${node.values.map((v) => JSON.stringify(v)).join('|')}`;
      break;
    case 'array':
      errs.type = 'Invalid input: expected array, received <type>';
      if (node.minLength != null) errs.minLength = `Too small: expected array to have >=${node.minLength} items`;
      if (node.maxLength != null) errs.maxLength = `Too big: expected array to have <=${node.maxLength} items`;
      break;
    case 'record':
      errs.type = 'Invalid input: expected record, received <type>';
      break;
    case 'object':
      errs.type = 'Invalid input: expected object, received <type>';
      if (node.unknownFields === 'strict') errs.unknownFields = 'Unrecognized key: "<key>"';
      break;
    case 'union':
      errs.union = 'Invalid input';
      break;
    default:
      break;
  }
  return errs;
}

function bumpStat(map, key) {
  map[key] = (map[key] ?? 0) + 1;
}

function convertSchema(zodSchema, compId, path, srcIndex, stats, byHandList) {
  const mods = {
    optional: false,
    nullable: false,
    hasDefault: false,
    defaultValue: undefined,
  };
  let cur = zodSchema;

  // Unwrap optional / nullable / default wrappers
  while (cur && cur._zod && cur._zod.def) {
    const def = cur._zod.def;
    bumpStat(stats.zodTypes, def.type);
    if (def.coerce) bumpStat(stats.zodTypes, `coerce:${def.type}`);

    if (def.type === 'optional') {
      mods.optional = true;
      cur = def.innerType;
    } else if (def.type === 'nullable') {
      mods.nullable = true;
      cur = def.innerType;
    } else if (def.type === 'default') {
      mods.optional = true;
      mods.hasDefault = true;
      mods.defaultValue = def.defaultValue;
      cur = def.innerType;
    } else if (def.type === 'pipe') {
      // Capture transforms in pipe.in or pipe.out
      const inDef = def.in?._zod?.def;
      const outDef = def.out?._zod?.def;
      if (inDef?.type === 'transform') {
        const entry = {
          kind: 'transform',
          path: path || '<root>',
          signature: String(inDef.transform ?? '').replace(/\s+/g, ' ').trim(),
          message: null,
        };
        entry.source = resolveByHandSource(srcIndex, compId, entry);
        entry.canonical = canonicalSignature(entry);
        byHandList.push(entry);
        cur = def.out;
        continue;
      }
      if (outDef?.type === 'transform') {
        const entry = {
          kind: 'transform',
          path: path || '<root>',
          signature: String(outDef.transform ?? '').replace(/\s+/g, ' ').trim(),
          message: null,
        };
        entry.source = resolveByHandSource(srcIndex, compId, entry);
        entry.canonical = canonicalSignature(entry);
        byHandList.push(entry);
        cur = def.in;
        continue;
      }
      cur = def.out;
    } else {
      break;
    }
  }

  const def = cur?._zod?.def;
  if (!def) return { kind: 'unknown', ...mods };

  const node = { kind: def.type };
  if (mods.optional) node.optional = true;
  if (mods.nullable) node.nullable = true;
  if (mods.hasDefault) {
    node.hasDefault = true;
    node.defaultValue = mods.defaultValue;
  }
  if (def.coerce) node.coerce = true;

  const customErr = extractErrorMsg(def.error);
  const checkErrors = {};

  if (def.type === 'object') {
    const ca = def.catchall?._zod?.def?.type;
    const unknownFields = ca === 'never' ? 'strict' : ca === 'unknown' ? 'passthrough' : 'strip';
    node.unknownFields = unknownFields;
    bumpStat(stats.unknownFieldModes, unknownFields);
    const shapeKeys = Object.keys(def.shape ?? {});
    node.fieldOrder = shapeKeys;
    node.fields = {};
    for (const k of shapeKeys) {
      node.fields[k] = convertSchema(def.shape[k], compId, path ? `${path}.${k}` : k, srcIndex, stats, byHandList);
    }
  } else if (def.type === 'enum') {
    node.values = Array.isArray(def.entries) ? [...def.entries] : Object.values(def.entries ?? {});
  } else if (def.type === 'literal') {
    node.values = [...(def.values ?? [])];
  } else if (def.type === 'array') {
    node.element = convertSchema(def.element, compId, `${path}[]`, srcIndex, stats, byHandList);
  } else if (def.type === 'record') {
    node.key = convertSchema(def.keyType, compId, `${path}.<k>`, srcIndex, stats, byHandList);
    node.value = convertSchema(def.valueType, compId, `${path}.<v>`, srcIndex, stats, byHandList);
  } else if (def.type === 'union') {
    node.options = (def.options ?? []).map((opt, idx) =>
      convertSchema(opt, compId, `${path}|${idx}`, srcIndex, stats, byHandList),
    );
  } else if (def.type === 'custom') {
    const fnStr = String(def.fn ?? '').replace(/\s+/g, ' ').trim();
    if (fnStr.includes('instanceof')) {
      node.customKind = 'bytes';
    }
    const entry = {
      kind: 'custom',
      path: path || '<root>',
      signature: fnStr,
      message: customErr,
    };
    entry.source = resolveByHandSource(srcIndex, compId, entry);
    entry.canonical = canonicalSignature(entry);
    byHandList.push(entry);
  } else if (def.type === 'transform') {
    const entry = {
      kind: 'transform',
      path: path || '<root>',
      signature: String(def.transform ?? '').replace(/\s+/g, ' ').trim(),
      message: null,
    };
    entry.source = resolveByHandSource(srcIndex, compId, entry);
    entry.canonical = canonicalSignature(entry);
    byHandList.push(entry);
  }

  for (const ch of def.checks ?? []) {
    const cdef = ch._zod?.def ?? ch;
    const ck = cdef.check;
    if (!ck) continue;
    bumpStat(stats.checkKinds, ck);
    const cerr = extractErrorMsg(cdef.error);

    if (ck === 'min_length') {
      node.minLength = cdef.minimum;
      if (cerr) checkErrors.minLength = cerr;
    } else if (ck === 'max_length') {
      node.maxLength = cdef.maximum;
      if (cerr) checkErrors.maxLength = cerr;
    } else if (ck === 'length_equals') {
      node.exactLength = cdef.length;
      if (cerr) checkErrors.exactLength = cerr;
    } else if (ck === 'greater_than') {
      node.min = { value: cdef.value, inclusive: Boolean(cdef.inclusive) };
      if (cerr) checkErrors.min = cerr;
    } else if (ck === 'less_than') {
      node.max = { value: cdef.value, inclusive: Boolean(cdef.inclusive) };
      if (cerr) checkErrors.max = cerr;
    } else if (ck === 'number_format') {
      if (cdef.format === 'safeint') node.int = true;
      else node.numberFormat = cdef.format;
      if (cerr) checkErrors.int = cerr;
    } else if (ck === 'string_format') {
      node.format = cdef.format;
      if (cdef.pattern instanceof RegExp) {
        node.pattern = { source: cdef.pattern.source, flags: cdef.pattern.flags };
      }
      if (cerr) checkErrors.format = cerr;
    } else if (ck === 'overwrite') {
      const tx = String(cdef.tx ?? '').replace(/\s+/g, ' ').trim();
      if (tx === '(input) => input.trim()') {
        node.trim = true;
      } else {
        const entry = {
          kind: 'transform',
          path: path || '<root>',
          signature: tx,
          message: null,
        };
        entry.source = resolveByHandSource(srcIndex, compId, entry);
        entry.canonical = canonicalSignature(entry);
        byHandList.push(entry);
      }
    } else if (ck === 'custom') {
      const isRefine = typeof cdef.fn === 'function';
      const entry = {
        kind: isRefine ? 'refine' : 'superRefine',
        path: path || '<root>',
        signature: isRefine ? String(cdef.fn).replace(/\s+/g, ' ').trim() : 'superRefine',
        message: cerr,
      };
      entry.source = resolveByHandSource(srcIndex, compId, entry);
      entry.canonical = canonicalSignature(entry);
      byHandList.push(entry);
    }
  }

  const defaults = zodDefaultError(node);
  const errors = { ...defaults, ...checkErrors };
  if (customErr) errors.type = customErr;
  if (Object.keys(errors).length > 0) node.errors = errors;

  return node;
}

function synthesizeStringForPattern(node) {
  if (node.format === 'uuid') return SAMPLE_UUID;
  if (node.format === 'url') return 'https://example.com/path';
  if (node.format === 'email') return 'alice@example.com';
  if (node.format === 'datetime') return '2026-01-15T12:00:00.000Z';
  const src = node.pattern?.source ?? '';
  if (src === '^\\d+$') return '12345';
  if (src === '^\\d{4}-\\d{2}-\\d{2}$') return '2026-01-15';
  if (src === '^[a-zA-Z0-9_-]+$') return 'valid_id-1';
  if (src === '^\\s*$') return '';
  if (src.startsWith('^gs:\\/\\/')) return 'gs://example-bucket/path/file.txt';
  if (src.startsWith('^app[')) return 'app1234567890abcd';
  if (src.startsWith('^rec[')) return 'rec1234567890abcd';
  if (src.includes('[0-9a-f]{8}-?')) return SAMPLE_UUID;

  const targetLen = Math.max(node.exactLength ?? 0, node.minLength ?? 0, 1);
  let s = 'x'.repeat(targetLen);
  if (node.maxLength != null && s.length > node.maxLength) s = s.slice(0, node.maxLength);
  return s;
}

function synthesizeValue(node, keyName = '') {
  if (!node) return null;
  if (node.hasDefault && node.defaultValue !== undefined) {
    return structuredClone(node.defaultValue);
  }
  switch (node.kind) {
    case 'string': {
      // Avoid blanks for URL/email/etc., otherwise pick readable string
      const base = synthesizeStringForPattern(node);
      if (node.minLength != null && base.length < node.minLength) {
        return base + 'x'.repeat(node.minLength - base.length);
      }
      return base;
    }
    case 'number': {
      let v = 1;
      if (node.min) {
        v = node.min.inclusive ? node.min.value : node.min.value + (node.int ? 1 : 0.5);
      }
      if (node.max) {
        const cap = node.max.inclusive ? node.max.value : node.max.value - (node.int ? 1 : 0.5);
        if (v > cap) v = cap;
      }
      if (node.int && !Number.isInteger(v)) v = Math.ceil(v);
      return v;
    }
    case 'boolean':
      return true;
    case 'enum':
      return node.values[0];
    case 'literal':
      return node.values[0];
    case 'array': {
      const min = node.minLength ?? 0;
      const count = min > 0 ? min : 1;
      const el = synthesizeValue(node.element, keyName);
      if (el === undefined) return [];
      return Array.from({ length: count }, () => structuredClone(el));
    }
    case 'record':
      return { a: synthesizeValue(node.value, 'a') ?? 'x' };
    case 'object': {
      const obj = {};
      for (const [k, field] of Object.entries(node.fields ?? {})) {
        if (field.optional && !field.hasDefault && field.kind !== 'object') {
          continue;
        }
        const v = synthesizeValue(field, k);
        if (v !== undefined) obj[k] = v;
      }
      return obj;
    }
    case 'union': {
      for (const opt of node.options ?? []) {
        if (opt.kind === 'custom') continue;
        const v = synthesizeValue(opt, keyName);
        if (v !== undefined) return v;
      }
      for (const opt of node.options ?? []) {
        if (opt.kind === 'custom' && opt.customKind === 'bytes') {
          return { $bytes: 'aGVsbG8=' };
        }
      }
      return undefined;
    }
    case 'unknown':
    case 'any':
      if (/data/i.test(keyName)) return { a: 1 };
      return 'sample';
    case 'custom':
      if (node.customKind === 'bytes') return { $bytes: 'aGVsbG8=' };
      return undefined;
    default:
      return undefined;
  }
}

function adjustGoodForKnownCrossFieldRules(compId, good) {
  if (!good || typeof good !== 'object') return good;
  if (compId === 'core.vector-search') {
    good.operation = 'query';
    good.queryVector = [0.1, 0.2, 0.3];
  } else if (compId === 'core.merge') {
    good.mode = 'inner';
    good.left = [{ a: 1 }];
    good.right = [{ b: 1 }];
    good.leftKey = 'a';
    good.rightKey = 'b';
  } else if (compId === 'kineticflux.http_request') {
    good.method = 'POST';
    good.url = 'https://example.com/hook';
    good.bodyType = 'json';
    good.body = { a: 1 };
  } else if (compId === 'core.api-poller') {
    good.method = 'GET';
    good.url = 'https://example.com/status';
    good.untilJsonPath = '$.done';
    good.intervalSeconds = 1;
    good.maxAttempts = 2;
  } else if (compId === 'weaviate.weaviate_search') {
    good.mode = 'nearVector';
    good.vector = [0.1, 0.2];
    delete good.certainty;
    delete good.distance;
  } else if (compId === 'qdrant.qdrant_delete_vectors') {
    good.ids = ['id-1'];
  } else if (compId === 'core.template-render') {
    good.data = { name: 'world' };
  }
  return good;
}

function hydrateBytes(val) {
  if (Array.isArray(val)) return val.map(hydrateBytes);
  if (val && typeof val === 'object') {
    const keys = Object.keys(val);
    if (keys.length === 1 && keys[0] === '$bytes' && typeof val.$bytes === 'string') {
      return Buffer.from(val.$bytes, 'base64');
    }
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = hydrateBytes(v);
    }
    return out;
  }
  return val;
}

function sanitizeForJson(val) {
  if (val === undefined) return { __omit: true };
  if (typeof val === 'number') {
    if (Number.isNaN(val)) return { $float: 'NaN' };
    if (val === Infinity) return { $float: 'Infinity' };
    if (val === -Infinity) return { $float: '-Infinity' };
    return val;
  }
  if (Array.isArray(val)) {
    return val.map((x) => {
      const s = sanitizeForJson(x);
      return s && s.__omit ? null : s;
    });
  }
  if (val && typeof val === 'object') {
    if (val instanceof Uint8Array) return { $bytes: Buffer.from(val).toString('base64') };
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      const s = sanitizeForJson(v);
      if (!(s && s.__omit)) out[k] = s;
    }
    return out;
  }
  return val;
}

function probesForNode(node, skippedHuge) {
  const probes = [];
  const seen = new Set();
  const add = (label, value) => {
    const key = label + '|' + JSON.stringify(value);
    if (seen.has(key)) return;
    seen.add(key);
    probes.push([label, value]);
  };

  add('null', null);

  // Representative wrong types
  const common = [
    ['empty', ''],
    ['space', ' '],
    ['str', 'x'],
    ['zero', 0],
    ['one', 1],
    ['bool_true', true],
    ['arr_empty', []],
    ['obj_empty', {}],
  ];
  for (const [l, v] of common) add(l, v);

  if (node.kind === 'string') {
    if (node.trim) add('trim', '  valid  ');
    if (node.minLength != null) {
      if (node.minLength <= MAX_STRING_BOUNDARY) {
        if (node.minLength > 0) add('min_len_minus_1', 'a'.repeat(node.minLength - 1));
        add('min_len', 'a'.repeat(node.minLength));
      } else {
        skippedHuge.push({ kind: 'string.minLength', value: node.minLength });
      }
    }
    if (node.maxLength != null) {
      if (node.maxLength <= MAX_STRING_BOUNDARY) {
        add('max_len', 'a'.repeat(node.maxLength));
        add('max_len_plus_1', 'a'.repeat(node.maxLength + 1));
      } else {
        skippedHuge.push({ kind: 'string.maxLength', value: node.maxLength });
      }
    }
    if (node.exactLength != null && node.exactLength <= MAX_STRING_BOUNDARY) {
      if (node.exactLength > 0) add('exact_len_minus_1', 'a'.repeat(node.exactLength - 1));
      add('exact_len', 'a'.repeat(node.exactLength));
      add('exact_len_plus_1', 'a'.repeat(node.exactLength + 1));
    }
    if (node.format === 'uuid') {
      add('uuid_ok', SAMPLE_UUID);
      add('uuid_nil', '00000000-0000-0000-0000-000000000000');
      add('uuid_bad_char', '01950000-0000-7000-8000-00000000000G');
      add('uuid_braces', `{${SAMPLE_UUID}}`);
      add('uuid_urn', `urn:uuid:${SAMPLE_UUID}`);
      add('uuid_no_dash', SAMPLE_UUID.replace(/-/g, ''));
      add('uuid_bad_ver', '01950000-0000-F000-8000-000000000001');
    } else if (node.format === 'url') {
      add('url_ok', 'https://a.b/c');
      add('url_ftp', 'ftp://a.b');
      add('url_spaces', ' https://a.b ');
      add('url_bare', 'a.b/c');
      add('url_empty_host', 'http://');
      add('url_space_inside', 'https://a b/');
    } else if (node.format === 'email') {
      add('email_ok', 'alice@example.com');
      add('email_bad', 'not-an-email');
      add('email_no_tld', 'alice@localhost');
    } else if (node.format === 'datetime') {
      add('dt_ok', '2026-01-15T12:00:00Z');
      add('dt_bad_date', '2026-02-29T12:00:00Z');
      add('dt_no_tz', '2026-01-15T12:00:00');
    } else if (node.format === 'regex') {
      add('regex_ok', synthesizeStringForPattern(node));
      add('regex_bad', '!!!invalid!!!');
    }
  } else if (node.kind === 'number') {
    add('neg_one', -1);
    add('float', 1.5);
    add('huge', 1e21);
    if (node.min) {
      add('min_minus_1', node.min.value - 1);
      add('min', node.min.value);
      add('min_plus_1', node.min.value + 1);
    }
    if (node.max) {
      add('max_minus_1', node.max.value - 1);
      add('max', node.max.value);
      add('max_plus_1', node.max.value + 1);
    }
    if (node.coerce) {
      for (const [l, v] of [
        ['coerce_sci', '5e2'],
        ['coerce_ws', ' 5 '],
        ['coerce_hex', '0x10'],
        ['coerce_bin', '0b10'],
        ['coerce_oct', '0o10'],
        ['coerce_nan', 'nan'],
        ['coerce_inf', 'Infinity'],
        ['coerce_inf_short', 'inf'],
        ['coerce_neg_inf', '-Infinity'],
        ['coerce_bool_false', false],
        ['coerce_arr_true', [true]],
        ['coerce_arr_one', [1]],
        ['coerce_arr_str_num', ['500']],
        ['coerce_float_int', 500.0],
      ]) add(l, v);
    }
  } else if (node.kind === 'enum') {
    const vals = node.values ?? [];
    for (const v of vals.slice(0, 3)) add(`enum_${String(v)}`, v);
    if (vals.length > 3) add(`enum_${String(vals[vals.length - 1])}`, vals[vals.length - 1]);
    add('enum_invalid', '__invalid_enum__');
    if (typeof vals[0] === 'string' && vals[0].toUpperCase() !== vals[0]) {
      add('enum_wrong_case', vals[0].toUpperCase());
    }
  } else if (node.kind === 'literal') {
    for (const v of (node.values ?? []).slice(0, 2)) add(`lit_${String(v)}`, v);
    add('lit_invalid', '__invalid_literal__');
  } else if (node.kind === 'array') {
    add('arr_null_el', [null]);
    add('arr_str_el', ['x']);
    add('arr_num_el', [1]);
    if (node.element?.coerce && node.element.kind === 'number') {
      for (const [l, v] of [
        ['arr_coerce_sci', ['5e2']],
        ['arr_coerce_ws', [' 5 ']],
        ['arr_coerce_hex', ['0x1f4']],
        ['arr_coerce_empty', ['']],
        ['arr_coerce_bool', [true]],
        ['arr_coerce_arr_true', [[true]]],
        ['arr_coerce_inf', ['inf']],
        ['arr_coerce_nan', ['nan']],
        ['arr_coerce_float', [500.0]],
      ]) add(l, v);
    }
    if (node.minLength != null && node.minLength <= MAX_ARRAY_BOUNDARY) {
      const el = synthesizeValue(node.element) ?? 1;
      if (node.minLength > 0) add('arr_min_minus_1', Array.from({ length: node.minLength - 1 }, () => el));
      add('arr_min', Array.from({ length: node.minLength }, () => el));
    }
    if (node.maxLength != null) {
      if (node.maxLength <= MAX_ARRAY_BOUNDARY) {
        const el = synthesizeValue(node.element) ?? 1;
        add('arr_max', Array.from({ length: node.maxLength }, () => el));
        add('arr_max_plus_1', Array.from({ length: node.maxLength + 1 }, () => el));
      } else {
        skippedHuge.push({ kind: 'array.maxLength', value: node.maxLength });
      }
    }
  } else if (node.kind === 'record') {
    add('rec_num', { a: 1 });
    add('rec_null', { a: null });
    add('rec_str', { a: 'b' });
  } else if (node.kind === 'custom' && node.customKind === 'bytes') {
    add('bytes_ok', { $bytes: 'aGVsbG8=' });
  } else if (node.kind === 'union' && (node.options ?? []).some((o) => o.kind === 'custom' && o.customKind === 'bytes')) {
    add('bytes_ok', { $bytes: 'aGVsbG8=' });
  }

  return probes;
}

function invalidValueFor(node) {
  if (!node) return null;
  switch (node.kind) {
    case 'string':
      return 12345;
    case 'number':
    case 'boolean':
    case 'object':
    case 'array':
    case 'record':
    case 'enum':
    case 'literal':
    case 'custom':
      return '__bad__';
    case 'union':
      return { __bad_union__: true };
    case 'unknown':
    case 'any':
      return node.nullable ? {} : null;
    default:
      return '__bad__';
  }
}

function buildReversedInvalidCopy(base, keys, fieldsMap) {
  // Build object inserting target keys in reversed order so tests verify
  // errors follow Zod schema declaration order rather than input key order.
  const out = {};
  const rev = [...keys].reverse();
  for (const k of rev) {
    out[k] = invalidValueFor(fieldsMap[k]);
  }
  for (const [k, v] of Object.entries(base ?? {})) {
    if (!(k in out)) out[k] = structuredClone(v);
  }
  return out;
}

function setAtPath(root, pathParts, value) {
  const clone = structuredClone(root);
  let cur = clone;
  for (let i = 0; i < pathParts.length - 1; i += 1) {
    const k = pathParts[i];
    if (!cur[k] || typeof cur[k] !== 'object') cur[k] = {};
    cur = cur[k];
  }
  cur[pathParts[pathParts.length - 1]] = value;
  return clone;
}

function deleteAtPath(root, pathParts) {
  const clone = structuredClone(root);
  let cur = clone;
  for (let i = 0; i < pathParts.length - 1; i += 1) {
    const k = pathParts[i];
    if (!cur[k] || typeof cur[k] !== 'object') return clone;
    cur = cur[k];
  }
  delete cur[pathParts[pathParts.length - 1]];
  return clone;
}

function collectObjectFieldPaths(node, prefix = [], depth = 0, out = []) {
  if (!node || node.kind !== 'object' || depth > 2) return out;
  for (const [k, field] of Object.entries(node.fields ?? {})) {
    const path = [...prefix, k];
    out.push({ path, node: field });
    if (field.kind === 'object') {
      collectObjectFieldPaths(field, path, depth + 1, out);
    }
  }
  return out;
}

function runCases(component, good, ast, skippedHuge) {
  const cases = [];
  const evalCase = (name, input) => {
    let res;
    try {
      res = component.inputSchema.safeParse(hydrateBytes(structuredClone(input)));
    } catch (err) {
      cases.push({ name, input, accepted: false, threw: String(err?.message ?? err) });
      return { success: false };
    }
    if (res.success) {
      cases.push({ name, input, accepted: true, data: sanitizeForJson(res.data) });
    } else {
      cases.push({
        name,
        input,
        accepted: false,
        issues: res.error.issues.map((iss) => ({
          path: iss.path.join('.'),
          message: iss.message,
        })),
      });
    }
    return res;
  };

  const goodRes = evalCase('good', good);
  const fieldPaths = collectObjectFieldPaths(ast);

  for (const { path, node } of fieldPaths) {
    const pStr = path.join('.');
    // Ensure parent object exists for nested probes
    let base = good;
    if (path.length > 1) {
      base = structuredClone(good);
      let cur = base;
      for (let i = 0; i < path.length - 1; i += 1) {
        if (!cur[path[i]] || typeof cur[path[i]] !== 'object') {
          cur[path[i]] = {};
        }
        cur = cur[path[i]];
      }
    }
    evalCase(`${pStr} missing`, deleteAtPath(base, path));
    for (const [label, val] of probesForNode(node, skippedHuge)) {
      evalCase(`${pStr}=${label}`, setAtPath(base, path, val));
    }
  }

  // Multi-field invalid cases (2 and 3 wrong fields) to verify schema-order errors
  if (ast.kind === 'object') {
    const order = ast.fieldOrder ?? Object.keys(ast.fields ?? {});
    const typedKeys = order.filter((k) => {
      const f = ast.fields[k];
      return f && f.kind !== 'unknown' && f.kind !== 'any';
    });
    if (typedKeys.length >= 2) {
      const first = typedKeys[0];
      const last = typedKeys[typedKeys.length - 1];
      evalCase(`multi_2_${last}_${first}`, buildReversedInvalidCopy(good, [first, last], ast.fields));
      if (typedKeys.length >= 4) {
        const k1 = typedKeys[1];
        const k2 = typedKeys[2];
        evalCase(`multi_2_${k2}_${k1}`, buildReversedInvalidCopy(good, [k1, k2], ast.fields));
      }
    }
    if (typedKeys.length >= 3) {
      const first = typedKeys[0];
      const mid = typedKeys[Math.floor(typedKeys.length / 2)];
      const last = typedKeys[typedKeys.length - 1];
      evalCase(`multi_3_${last}_${mid}_${first}`, buildReversedInvalidCopy(good, [first, mid, last], ast.fields));
      evalCase(`multi_3_${typedKeys[0]}_${typedKeys[1]}_${typedKeys[2]}`, buildReversedInvalidCopy(good, [typedKeys[0], typedKeys[1], typedKeys[2]], ast.fields));
    }
    // Nested object multi-field invalid case
    for (const { path, node } of fieldPaths) {
      if (node.kind === 'object') {
        const nOrder = node.fieldOrder ?? Object.keys(node.fields ?? {});
        const nTyped = nOrder.filter((k) => {
          const f = node.fields[k];
          return f && f.kind !== 'unknown' && f.kind !== 'any';
        });
        if (nTyped.length >= 2) {
          const nFirst = nTyped[0];
          const nLast = nTyped[nTyped.length - 1];
          const nestedBad = buildReversedInvalidCopy({}, [nFirst, nLast], node.fields);
          evalCase(`multi_nested_${path.join('.')}_${nLast}_${nFirst}`, setAtPath(good, path, nestedBad));
        }
      }
    }
  }

  // Unknown key probe for root object
  if (ast.kind === 'object') {
    const withExtra = structuredClone(good);
    withExtra.__unknown_probe = 123;
    evalCase('__unknown_probe', withExtra);
  }

  return { cases, goodAccepted: Boolean(goodRes?.success) };
}

function sha256Dir(dir) {
  const hash = createHash('sha256');
  const walk = (d) => {
    for (const ent of readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = join(d, ent.name);
      if (ent.isDirectory()) walk(full);
      else {
        hash.update(relative(dir, full));
        hash.update('\0');
        hash.update(readFileSync(full));
        hash.update('\0');
      }
    }
  };
  walk(dir);
  return hash.digest('hex');
}

function checkFieldOrderRecursive(node, compId, path) {
  if (!node || typeof node !== 'object') return;
  if (node.kind === 'object') {
    const keys = Object.keys(node.fields ?? {});
    if (!Array.isArray(node.fieldOrder)) {
      throw new Error(`Missing fieldOrder in ${compId} at ${path || '<root>'}`);
    }
    if (node.fieldOrder.length !== keys.length || node.fieldOrder.some((k, i) => k !== keys[i])) {
      throw new Error(`fieldOrder mismatch in ${compId} at ${path || '<root>'}: ${JSON.stringify(node.fieldOrder)} vs ${JSON.stringify(keys)}`);
    }
    for (const k of keys) {
      checkFieldOrderRecursive(node.fields[k], compId, path ? `${path}.${k}` : k);
    }
  } else if (node.kind === 'array' && node.element) {
    checkFieldOrderRecursive(node.element, compId, `${path}[]`);
  } else if (node.kind === 'record' && node.value) {
    checkFieldOrderRecursive(node.value, compId, `${path}.<v>`);
  } else if (node.kind === 'union' && Array.isArray(node.options)) {
    node.options.forEach((opt, i) => checkFieldOrderRecursive(opt, compId, `${path}|${i}`));
  }
}

function runSelfTest(outDir, expectedCount) {
  const index = JSON.parse(readFileSync(join(outDir, 'index.json'), 'utf8'));
  const schemaFiles = readdirSync(join(outDir, 'schemas')).filter((f) => f.endsWith('.json'));
  const inputFiles = readdirSync(join(outDir, 'inputs')).filter((f) => f.endsWith('.json'));
  if (schemaFiles.length !== expectedCount) {
    throw new Error(`Expected ${expectedCount} schema files, got ${schemaFiles.length}`);
  }
  if (inputFiles.length !== expectedCount) {
    throw new Error(`Expected ${expectedCount} input files, got ${inputFiles.length}`);
  }
  if (index.goodAcceptedCount !== expectedCount || index.goodRejected.length !== 0) {
    throw new Error(`Expected ${expectedCount}/${expectedCount} goodAccepted, got ${index.goodAcceptedCount}: ${JSON.stringify(index.goodRejected.slice(0, 10))}`);
  }
  for (const sf of schemaFiles) {
    const sdoc = JSON.parse(readFileSync(join(outDir, 'schemas', sf), 'utf8'));
    checkFieldOrderRecursive(sdoc.schema, sdoc.componentId, '');
  }
  for (const inf of inputFiles) {
    const idoc = JSON.parse(readFileSync(join(outDir, 'inputs', inf), 'utf8'));
    if (!idoc.goodAccepted) {
      throw new Error(`goodAccepted is false for ${idoc.componentId}`);
    }
    if (!idoc.cases.some((c) => c.accepted)) {
      throw new Error(`No accepted case for ${idoc.componentId}`);
    }
  }
  const unresolved = index.byHand.filter((b) => !/^src\/.+:\d+$/.test(b.source));
  if (unresolved.length > 0) {
    throw new Error(`Unresolved byHand sources: ${JSON.stringify(unresolved, null, 2)}`);
  }

  const leakRe = /\/Users\/|\/private\/tmp\/|darwin/i;
  const checkLeaks = (dir) => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, ent.name);
      if (ent.isDirectory()) checkLeaks(full);
      else if (ent.name.endsWith('.json')) {
        const text = readFileSync(full, 'utf8');
        if (leakRe.test(text)) {
          throw new Error(`Machine path leak detected in ${full}`);
        }
      }
    }
  };
  checkLeaks(outDir);
  console.log(`SELF_TEST_OK schemas=${schemaFiles.length} inputs=${inputFiles.length} goodAccepted=${index.goodAcceptedCount}/${expectedCount} fieldOrder=ok byHandGroups=${index.byHand.length} unresolved=0 leaks=0`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const indexUrl = pathToFileURL(join(opts.runnerDist, 'index.js')).href;
  const { ALL_COMPONENTS } = await import(indexUrl);
  const srcIndex = indexRunnerSources(opts.runnerSrc);

  const schemasDir = join(opts.outDir, 'schemas');
  const inputsDir = join(opts.outDir, 'inputs');
  rmSync(schemasDir, { recursive: true, force: true });
  rmSync(inputsDir, { recursive: true, force: true });
  mkdirSync(schemasDir, { recursive: true });
  mkdirSync(inputsDir, { recursive: true });

  const sorted = [...ALL_COMPONENTS].sort((a, b) =>
    `${a.vendor}.${a.componentName}`.localeCompare(`${b.vendor}.${b.componentName}`),
  );

  const stats = {
    zodTypes: {},
    checkKinds: {},
    unknownFieldModes: {},
  };
  const byHandAgg = new Map();
  const notGoodAccepted = [];
  const skippedHuge = [];
  let totalCases = 0;

  for (const comp of sorted) {
    const compId = `${comp.vendor}.${comp.componentName}`;
    const byHandList = [];
    const schemaAst = convertSchema(comp.inputSchema, compId, '', srcIndex, stats, byHandList);

    const schemaDoc = {
      schemaVersion: 1,
      componentId: compId,
      vendor: comp.vendor,
      componentName: comp.componentName,
      version: comp.version,
      kind: comp.kind,
      schema: schemaAst,
      byHand: byHandList.map((b) => ({
        kind: b.kind,
        path: b.path,
        canonical: b.canonical,
        ...(b.message ? { message: b.message } : {}),
        source: b.source,
      })),
    };
    writeFileSync(join(schemasDir, `${compId}.json`), JSON.stringify(schemaDoc, null, 2) + '\n');

    for (const b of byHandList) {
      const key = `${b.kind}|${b.canonical}|${b.source}`;
      if (!byHandAgg.has(key)) {
        byHandAgg.set(key, {
          kind: b.kind,
          canonical: b.canonical,
          source: b.source,
          ...(b.message ? { message: b.message } : {}),
          steps: new Set(),
        });
      }
      byHandAgg.get(key).steps.add(compId);
    }

    const rawGood = synthesizeValue(schemaAst);
    const good = adjustGoodForKnownCrossFieldRules(compId, rawGood);
    const compSkipped = [];
    const { cases, goodAccepted } = runCases(comp, good, schemaAst, compSkipped);
    totalCases += cases.length;
    if (!goodAccepted) {
      const firstErr = cases[0]?.issues?.[0] ?? cases[0]?.threw ?? 'unknown';
      notGoodAccepted.push({ componentId: compId, reason: firstErr });
    }
    for (const sk of compSkipped) skippedHuge.push({ componentId: compId, ...sk });

    const inputsDoc = {
      schemaVersion: 1,
      componentId: compId,
      version: comp.version,
      goodAccepted,
      cases,
    };
    writeFileSync(join(inputsDir, `${compId}.json`), JSON.stringify(inputsDoc) + '\n');
  }

  const sortObj = (o) => Object.fromEntries(Object.entries(o).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
  const byHandSummary = [...byHandAgg.values()]
    .map((x) => ({
      kind: x.kind,
      canonical: x.canonical,
      source: x.source,
      ...(x.message ? { message: x.message } : {}),
      stepCount: x.steps.size,
      steps: [...x.steps].sort(),
    }))
    .sort((a, b) => b.stepCount - a.stepCount || a.source.localeCompare(b.source) || a.canonical.localeCompare(b.canonical));

  const indexDoc = {
    schemaVersion: 1,
    totalSteps: sorted.length,
    totalCases,
    goodAcceptedCount: sorted.length - notGoodAccepted.length,
    goodRejected: notGoodAccepted,
    counts: {
      zodTypes: sortObj(stats.zodTypes),
      checkKinds: sortObj(stats.checkKinds),
      unknownFieldModes: sortObj(stats.unknownFieldModes),
    },
    skippedHugeBoundaries: skippedHuge,
    byHand: byHandSummary,
  };
  writeFileSync(join(opts.outDir, 'index.json'), JSON.stringify(indexDoc, null, 2) + '\n');

  console.log(
    `EXPORTED steps=${sorted.length} cases=${totalCases} goodAccepted=${indexDoc.goodAcceptedCount}/${sorted.length} byHandGroups=${byHandSummary.length} sha256=${sha256Dir(opts.outDir)}`,
  );
  if (notGoodAccepted.length > 0) {
    console.log('NOT_GOOD_ACCEPTED:', JSON.stringify(notGoodAccepted.slice(0, 15)));
  }
  if (opts.selfTest) {
    runSelfTest(opts.outDir, sorted.length);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
