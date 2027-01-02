#!/usr/bin/env node
/**
 * Records all 40 A13 whole-flow fixtures against the real Node worker using
 * shared temporary kf-ext-a2-pg and kf-ext-a2-redis containers, then replays
 * every recorded file to verify determinism and 40/40 pass.
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildFlowSpecs } from './flow-specs.mjs';
import {
  compareFlowResults,
  DEFAULT_RUNNER_DIST,
  runSingleFlow,
  spawnWorkerProcess,
  startHarnessServers,
  startInfra,
  stopInfra,
} from './run-flow.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, '../../recordings/flows');

async function main() {
  const onlyArg = process.argv.indexOf('--only');
  const onlyRe = onlyArg >= 0 ? new RegExp(process.argv[onlyArg + 1]) : null;
  const skipReplay = process.argv.includes('--no-replay');
  const verbose = process.argv.includes('--verbose');

  const specs = buildFlowSpecs().filter((f) => !onlyRe || onlyRe.test(f.id));
  if (!onlyRe) {
    rmSync(OUT_DIR, { recursive: true, force: true });
  }
  mkdirSync(OUT_DIR, { recursive: true });

  let infra = null;
  let servers = null;
  let sharedWorker = null;
  const summary = [];

  try {
    infra = await startInfra({ runnerDist: DEFAULT_RUNNER_DIST });
    servers = await startHarnessServers();
    sharedWorker = spawnWorkerProcess({
      worker: 'node',
      runnerDist: DEFAULT_RUNNER_DIST,
      workerDbUrl: infra.workerDbUrl,
      redisUrl: infra.redisUrl,
      svcUrl: servers.svcUrl,
      vendorPort: servers.vendorPort,
      maxRunTimeoutS: 60,
      concurrency: 4,
      heartbeatIntervalS: 1,
      verbose,
    });
    await sharedWorker.waitReady();

    for (const spec of specs) {
      const dedicated = Boolean(spec.runConfig?.dedicatedWorker);
      let activeWorker = sharedWorker;
      let tempWorker = null;
      if (dedicated) {
        await sharedWorker.stop();
        tempWorker = spawnWorkerProcess({
          worker: 'node',
          runnerDist: DEFAULT_RUNNER_DIST,
          workerDbUrl: infra.workerDbUrl,
          redisUrl: infra.redisUrl,
          svcUrl: servers.svcUrl,
          vendorPort: servers.vendorPort,
          maxRunTimeoutS: spec.runConfig.workerMaxRunTimeoutS ?? 2,
          concurrency: 1,
          heartbeatIntervalS: 1,
          verbose,
        });
        await tempWorker.waitReady();
        activeWorker = tempWorker;
      }

      try {
        const { normalized } = await runSingleFlow({ flow: spec, infra, servers, runnerDist: DEFAULT_RUNNER_DIST });
        const outDoc = { ...spec, expected: normalized };
        writeFileSync(path.join(OUT_DIR, `${spec.id}.json`), JSON.stringify(outDoc, null, 2) + '\n');
        console.log(
          `RECORDED ${spec.id} [${spec.category}] status=${normalized.flowRun.status} attempt=${normalized.flowRun.attempt} vertices=${normalized.vertexResults.length} events=${normalized.events.length} vendorReqs=${normalized.vendorRequests.length}`,
        );
        summary.push({
          id: spec.id,
          category: spec.category,
          status: normalized.flowRun.status,
          attempt: normalized.flowRun.attempt,
          vertices: normalized.vertexResults.length,
          events: normalized.events.length,
          vendorReqs: normalized.vendorRequests.length,
          allowedOrders: (spec.allowedOrders ?? []).length,
        });
      } finally {
        if (tempWorker) {
          await tempWorker.stop();
          sharedWorker = spawnWorkerProcess({
            worker: 'node',
            runnerDist: DEFAULT_RUNNER_DIST,
            workerDbUrl: infra.workerDbUrl,
            redisUrl: infra.redisUrl,
            svcUrl: servers.svcUrl,
            vendorPort: servers.vendorPort,
            maxRunTimeoutS: 60,
            concurrency: 4,
            heartbeatIntervalS: 1,
            verbose,
          });
          await sharedWorker.waitReady();
        }
      }
    }

    if (!skipReplay) {
      let failed = 0;
      for (const spec of specs) {
        if (spec.runConfig?.dedicatedWorker) {
          await sharedWorker.stop();
          const tw = spawnWorkerProcess({
            worker: 'node',
            runnerDist: DEFAULT_RUNNER_DIST,
            workerDbUrl: infra.workerDbUrl,
            redisUrl: infra.redisUrl,
            svcUrl: servers.svcUrl,
            vendorPort: servers.vendorPort,
            maxRunTimeoutS: spec.runConfig.workerMaxRunTimeoutS ?? 2,
            concurrency: 1,
            heartbeatIntervalS: 1,
            verbose,
          });
          await tw.waitReady();
          try {
            const saved = JSON.parse((await import('node:fs')).readFileSync(path.join(OUT_DIR, `${spec.id}.json`), 'utf8'));
            const { normalized } = await runSingleFlow({ flow: saved, infra, servers, runnerDist: DEFAULT_RUNNER_DIST });
            const diffs = compareFlowResults(saved.expected, normalized, saved.allowedOrders ?? []);
            if (diffs.length) {
              failed += 1;
              console.error(`REPLAY_FAIL ${spec.id}:\n${diffs.join('\n')}`);
            } else {
              console.log(`REPLAY_OK ${spec.id}`);
            }
          } finally {
            await tw.stop();
            sharedWorker = spawnWorkerProcess({
              worker: 'node',
              runnerDist: DEFAULT_RUNNER_DIST,
              workerDbUrl: infra.workerDbUrl,
              redisUrl: infra.redisUrl,
              svcUrl: servers.svcUrl,
              vendorPort: servers.vendorPort,
              maxRunTimeoutS: 60,
              concurrency: 4,
              heartbeatIntervalS: 1,
              verbose,
            });
            await sharedWorker.waitReady();
          }
          continue;
        }
        const saved = JSON.parse((await import('node:fs')).readFileSync(path.join(OUT_DIR, `${spec.id}.json`), 'utf8'));
        const { normalized } = await runSingleFlow({ flow: saved, infra, servers, runnerDist: DEFAULT_RUNNER_DIST });
        const diffs = compareFlowResults(saved.expected, normalized, saved.allowedOrders ?? []);
        if (diffs.length) {
          failed += 1;
          console.error(`REPLAY_FAIL ${spec.id}:\n${diffs.join('\n')}`);
        } else {
          console.log(`REPLAY_OK ${spec.id}`);
        }
      }
      if (failed > 0) {
        throw new Error(`Replay failed for ${failed}/${specs.length} flows`);
      }
      console.log(`ALL_FLOWS_OK recorded=${specs.length} replayed=${specs.length}`);
    }
  } finally {
    await sharedWorker?.stop();
    await servers?.close();
    await stopInfra(infra);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
