#!/usr/bin/env node
/**
 * CLI entrypoint for recording deterministic Node connector fixtures.
 *
 * Usage:
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record.mjs --group g1 [--only regex]
 *   KF_NODE_RUNNER_DIST=/path/to/runner/dist node record.mjs --self-test
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { assertNoMachineLeaks, closeHooks, installHooks, REAL_MACHINE_NEEDLES } from './hooks.mjs';
import { loadRunner, runRecordedCase } from './engine-runner.mjs';
import { verifyStepCoverage } from './coverage.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROOF_CRATE_ROOT = path.resolve(HERE, '../..');
const RECORDINGS_ROOT = path.join(PROOF_CRATE_ROOT, 'recordings');

function parseArgs(argv) {
  const args = { group: null, only: null, selfTest: false, runnerCommit: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--group') args.group = argv[++i];
    else if (a === '--only') args.only = new RegExp(argv[++i]);
    else if (a === '--self-test') args.selfTest = true;
    else if (a === '--runner-commit') args.runnerCommit = argv[++i];
    else throw new Error(`Unknown argument: ${a}`);
  }
  return args;
}

function detectRunnerCommit(distRoot, override) {
  if (override) return override;
  const repoDir = path.resolve(distRoot, '..');
  try {
    return execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

async function runSelfTest(runner) {
  // 1. Unprepared HTTP request MUST abort the recorder (fatalError), never pass silently.
  const AirtableCreate = runner.byId.get('airtable.airtable-create-record');
  let caughtUnprepared = false;
  try {
    await runRecordedCase(
      AirtableCreate,
      'airtable.airtable-create-record',
      {
        name: 'selftest_unprepared',
        kind: 'vendor error',
        inputs: JSON.stringify({
          connectorInstanceId: '11111111-1111-4111-8111-111111111111',
          baseId: 'app00000000000000',
          tableIdOrName: 'Tasks',
          fields: { Name: 'x' },
        }),
        connection: { authType: 'AIRTABLE_PAT', creds: { apiKey: 'pat_invented' } },
        preparedAnswers: [],
      },
      runner,
    );
  } catch (err) {
    if (err.message.includes('FATAL RECORDER ERROR') && err.message.includes('Unprepared request')) {
      caughtUnprepared = true;
    } else {
      throw err;
    }
  }
  if (!caughtUnprepared) throw new Error('Self-test failed: unprepared request did not raise FATAL RECORDER ERROR');

  // 2. Failing ordinary case MUST abort the recorder.
  let caughtOrdinary = false;
  try {
    await runRecordedCase(
      AirtableCreate,
      'airtable.airtable-create-record',
      {
        name: 'selftest_ordinary_fail',
        kind: 'ordinary',
        inputs: JSON.stringify({
          connectorInstanceId: '11111111-1111-4111-8111-111111111111',
          baseId: 'app00000000000000',
          tableIdOrName: 'Tasks',
          fields: { Name: 'x' },
        }),
        connection: { missing: true },
        preparedAnswers: [],
      },
      runner,
    );
  } catch (err) {
    if (err.message.includes('ORDINARY CASE FAILED')) {
      caughtOrdinary = true;
    } else {
      throw err;
    }
  }
  if (!caughtOrdinary) throw new Error('Self-test failed: failing ordinary case did not abort');

  // 3. Incomplete manifest coverage (missing optional input) MUST abort.
  let caughtCoverage = false;
  try {
    verifyStepCoverage(
      AirtableCreate,
      runner.manifestOf(AirtableCreate),
      [
        {
          kind: 'ordinary',
          inputs: JSON.stringify({
            connectorInstanceId: '11111111-1111-4111-8111-111111111111',
            baseId: 'app00000000000000',
            tableIdOrName: 'Tasks',
            fields: { Name: 'x' },
          }),
          outcome: { status: 'ok', output: '{}' },
        },
      ],
    );
  } catch (err) {
    if (err.message.includes('COVERAGE INCOMPLETE')) caughtCoverage = true;
    else throw err;
  }
  if (!caughtCoverage) throw new Error('Self-test failed: incomplete coverage did not abort');

  // 4. Ordinary request containing undefined / NaN / [object Object] MUST abort.
  const LinkedInList = runner.byId.get('linkedin.linkedin-list-posts');
  let caughtBadToken = false;
  try {
    await runRecordedCase(
      LinkedInList,
      'linkedin.linkedin-list-posts',
      {
        name: 'selftest_bad_token',
        kind: 'ordinary',
        inputs: JSON.stringify({ connectorInstanceId: '11111111-1111-4111-8111-111111111111' }),
        connection: { authType: 'LINKEDIN_OAUTH2', creds: { accessToken: 'li_invented' } },
        preparedAnswers: [{
          status: 200,
          headers: [['content-type', 'application/json']],
          bodyBase64: Buffer.from(JSON.stringify({ elements: [] }), 'utf8').toString('base64'),
        }],
      },
      runner,
    );
  } catch (err) {
    if (err.message.includes('BAD ORDINARY REQUEST') && err.message.includes('undefined')) caughtBadToken = true;
    else throw err;
  }
  if (!caughtBadToken) throw new Error('Self-test failed: bad ordinary request token did not abort');

  // 5. Machine-identifier leak guard MUST abort on raw, base64, and gzip-in-base64.
  const needle = REAL_MACHINE_NEEDLES[0];
  if (!needle) throw new Error('Self-test failed: REAL_MACHINE_NEEDLES is empty');
  const leakPayloads = [
    ['raw', { foo: `path:${needle}` }],
    ['base64', { bodyBase64: Buffer.from(`path:${needle}`, 'utf8').toString('base64') }],
    ['gzip', { bodyBase64: zlib.gzipSync(Buffer.from(`path:${needle}`, 'utf8')).toString('base64') }],
  ];
  for (const [kind, obj] of leakPayloads) {
    let caught = false;
    try {
      assertNoMachineLeaks(`selftest_${kind}`, JSON.stringify(obj), obj);
    } catch (err) {
      if (err.message.includes('[MACHINE LEAK]')) caught = true;
      else throw err;
    }
    if (!caught) throw new Error(`Self-test failed: machine leak (${kind}) did not abort`);
  }

  console.log('SELF-TEST OK: unprepared request aborted; failing ordinary case aborted; incomplete coverage aborted; bad ordinary request aborted; machine leak aborted.');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const distRoot = process.env.KF_NODE_RUNNER_DIST;
  if (!distRoot) throw new Error('KF_NODE_RUNNER_DIST environment variable is required');

  await installHooks(distRoot);
  try {
    const runner = await loadRunner(distRoot);
    if (args.selfTest) {
      await runSelfTest(runner);
      return;
    }

    if (!args.group) throw new Error('--group <name> is required');
    const suitePath = path.join(HERE, 'suites', `${args.group}.mjs`);
    const suiteMod = await import(pathToFileURL(suitePath).href);
    const stepSpecs = await suiteMod.buildSuite(runner);
    const runnerCommit = detectRunnerCommit(distRoot, args.runnerCommit);
    const outDir = path.join(RECORDINGS_ROOT, args.group);
    fs.mkdirSync(outDir, { recursive: true });

    let totalSteps = 0;
    let totalCases = 0;
    let totalOrdinaryOk = 0;
    const summary = [];

    for (const spec of stepSpecs) {
      if (args.only && !args.only.test(spec.component)) continue;
      const Step = runner.byId.get(spec.component);
      if (!Step) throw new Error(`Component not found in runner dist: ${spec.component}`);

      const cases = [];
      let ordOk = 0;
      for (const caseSpec of spec.cases) {
        const rec = await runRecordedCase(Step, spec.component, caseSpec, runner);
        cases.push(rec);
        if (rec.kind === 'ordinary' && rec.outcome.status === 'ok') ordOk++;
      }

      verifyStepCoverage(Step, runner.manifestOf(Step), cases, spec.coverageOpts);

      const fileObj = {
        formatVersion: 1,
        runnerCommit,
        group: args.group,
        component: spec.component,
        version: Step.version,
        kind: String(Step.kind).toUpperCase(),
        repeatSafety: typeof Step.repeatSafety === 'function' ? 'dynamic' : String(Step.repeatSafety ?? 'read-only'),
        ...(spec.transport ? { transport: spec.transport } : {}),
        cases,
      };
      const outPath = path.join(outDir, `${spec.component}.json`);
      const serialized = JSON.stringify(fileObj, null, 2) + '\n';
      assertNoMachineLeaks(spec.component, serialized, fileObj);
      fs.writeFileSync(outPath, serialized, 'utf8');

      totalSteps++;
      totalCases += cases.length;
      totalOrdinaryOk += ordOk;
      summary.push({ component: spec.component, cases: cases.length, ordinaryOk: ordOk });
    }

    console.log(
      JSON.stringify(
        { group: args.group, runnerCommit, totalSteps, totalCases, totalOrdinaryOk, summary },
        null,
        2,
      ),
    );
  } finally {
    await closeHooks();
  }
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
