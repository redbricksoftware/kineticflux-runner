/**
 * The On-Prem Agent with the real service. This file is kept with the agent and runs in a clone of
 * svc: copy it to `test/` there, give DB_* and REDIS_URL of a Postgres and a Redis for tests, and run
 *   AGENT_PROGRAM='["/path/to/kf-worker"]' npm run test:e2e:parallel -- realAgent
 * With '["node","/path/to/runner/dist/cli.js"]' it is the agent of Node.
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import { getDataSourceToken } from '@nestjs/typeorm';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import type { DataSource } from 'typeorm';
import { Flow, FlowRun, FlowVersion, type FlowGraph, PermissionENUM, SecretKindENUM } from '@kineticflux/shared-dto';
import { bootstrapTestUser, type BootstrappedUser } from './helpers/authBootstrap.js';
import { type SeededFixture, seedOrgAndFlow } from './helpers/seedFixtures.js';

const PORT = 47830;
const URL_ = `http://127.0.0.1:${PORT}`;
const [command, ...first] = JSON.parse(process.env.AGENT_PROGRAM!) as string[];

describe('a real agent with the real service', () => {
  let app: INestApplication, ds: DataSource, mine: SeededFixture, admin: BootstrappedUser, agentId: string, secretRefId: string;
  const home = mkdtempSync(join(tmpdir(), 'kf-real-agent-'));
  const env = { PATH: process.env.PATH, HOME: home, WORKER_AGENT_HEARTBEAT_INTERVAL_MS: '500' };
  let out = '';
  let child: ReturnType<typeof spawn>;
  let ended: Promise<number | null>;
  const call = async (method: string, path: string, body?: object) => {
    const res = await fetch(`${URL_}/organizations/${mine.org.organizationId}${path}`, { method, headers: { Authorization: `Bearer ${admin.accessToken}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    const text = await res.text();
    if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text}`);
    return (text ? JSON.parse(text) : undefined) as Record<string, string>;
  };
  const agent = async (args: string[], more = {}) => {
    const done = spawn(command, [...first, 'agent', ...args], { env: { ...env, ...more } });
    let said = '';
    for (const from of [done.stdout, done.stderr]) from.on('data', (d) => (said += d));
    const code = await new Promise((resolve) => done.on('close', resolve));
    if (code !== 0) throw new Error(`${args.join(' ')}: ${said}`);
  };
  const start = () => {
    child = spawn(command, [...first, 'agent', 'run'], { env });
    child.stdout!.on('data', (d) => (out += d));
    child.stderr!.on('data', (d) => (out += d));
    ended = new Promise((resolve) => child.on('close', resolve));
  };
  const until = async (what: string, is: () => Promise<boolean> | boolean, ms = 40_000) => {
    for (const end = Date.now() + ms; !(await is()); await sleep(100)) if (Date.now() > end) throw new Error(`too long: ${what}\n${out.slice(-4000)}`);
  };
  const node = (id: string, componentId: string, componentVersion: number, data: object) => ({ id, type: 'component', position: { x: 0, y: 0 }, data: { componentId, componentVersion, label: id, ...data } });
  const runFlow = async (nodes: object[], more: object = {}) => {
    const flow = await ds.getRepository(Flow).findOneByOrFail({ flowId: mine.flow.flowId, organizationId: mine.org.organizationId });
    await ds.getRepository(FlowVersion).update({ flowVersionId: flow.publishedVersionId!, organizationId: mine.org.organizationId }, { data: { nodes, edges: [], viewport: { x: 0, y: 0, zoom: 1 } } as unknown as FlowGraph as never });
    return (await call('POST', `/flows/${mine.flow.flowId}/runs`, { inputs: {}, mode: 'prod', maxRetries: 1, ...more })).flowRunId;
  };
  const row = (flowRunId: string) => ds.getRepository(FlowRun).findOneByOrFail({ flowRunId, organizationId: mine.org.organizationId });
  const end = async (flowRunId: string) => {
    await until(`end of ${flowRunId}`, async () => !['QUEUED', 'RUNNING', 'PENDING'].includes((await row(flowRunId)).status));
    const [{ status, result, error }] = await ds.query(`SELECT status, result, error FROM flow_runs WHERE "flowRunId" = $1`, [flowRunId]);
    return { status, result, error };
  };

  beforeAll(async () => {
    process.env.SVC_PUBLIC_URL = URL_;
    const { AppModule } = await import('../src/app.module.js');
    const module = await Test.createTestingModule({ imports: [AppModule] }).compile();
    app = module.createNestApplication();
    app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));
    await app.listen(PORT, '127.0.0.1');
    ds = module.get(getDataSourceToken());
    mine = await seedOrgAndFlow(ds);
    const p = PermissionENUM;
    admin = await bootstrapTestUser(ds, mine.org.organizationId, module.get(JwtService), [p.AGENT_CREATE, p.AGENT_READ, p.AGENT_UPDATE, p.AGENT_DELETE, p.SECRET_MANAGE, p.MANAGE_ORG_VAULT, p.FLOW_EDIT, p.FLOW_READ, p.FLOW_EXECUTE]);
    await call('POST', '/vault/initialize', { recovery: { totalShares: 5, threshold: 3 } });
  }, 120_000);
  afterAll(async () => {
    child?.kill('SIGKILL');
    rmSync(home, { recursive: true, force: true });
    (app?.getHttpServer() as { closeAllConnections?: () => void })?.closeAllConnections?.();
    await app?.close();
  });

  it('registers, enrols and runs', async () => {
    const created = await call('POST', '/agents', { name: 'warehouse' });
    agentId = created.agentId;
    writeFileSync(join(home, 'token'), created.registrationToken, { mode: 0o600 });
    await agent(['register', '--agent-id', agentId, '--cloud-url', URL_, '--registration-token-file', join(home, 'token')]);
    await call('PUT', '/agents/secret-delivery', { enabled: true });
    const { enrolmentCode } = await call('POST', `/agents/${agentId}/enrolment-code`);
    await agent(['enrol'], { AGENT_ENROLMENT_CODE: enrolmentCode });
    await ds.getRepository(Flow).update({ flowId: mine.flow.flowId, organizationId: mine.org.organizationId }, { executionTargetAgentId: agentId });
    secretRefId = (await call('POST', '/secret-refs', { name: 'Warehouse password', kind: SecretKindENUM.GENERIC, value: 'marker-secret-value', allowedOnAgents: true })).secretRefId;
    start();
    await until('the stream', () => out.includes('Connected to cloud via SSE'));
  }, 90_000);

  it('a run that succeeds', async () => {
    expect(await end(await runFlow([node('say', 'core.logger', 2, { data: { a: 1 }, message: 'hello {{a}}', level: 'info' })]))).toEqual({ status: 'SUCCEEDED', result: { outputs: { say: { data: { a: 1 } } } }, error: null });
  }, 60_000);

  it('a run that fails, one that is too slow and one that the user cancels', async () => {
    const failed = await end(await runFlow([node('pick', 'core.json-transform', 2, { operation: 'select', data: {} })]));
    expect(failed).toMatchObject({ status: 'FAILED', error: { message: expect.stringContaining('select requires a non-empty jsonPath') } });
    const wait = [node('wait', 'core.delay', 4, { mode: 'duration', durationMs: 60_000 })];
    expect((await end(await runFlow(wait, { timeoutSeconds: 1 }))).status).toBe('TIMED_OUT');
    const id = await runFlow(wait);
    await until('it runs', async () => (await row(id)).status === 'RUNNING');
    await call('POST', `/runs/${id}/cancel`);
    expect((await end(id)).status).toBe('CANCELLED');
  }, 90_000);

  it('a stored secret arrives encrypted and is used', async () => {
    const failed = await end(await runFlow([node('user', 'auth0.auth0_create_user', 2, { connectorInstanceId: '0197f1de-0000-7000-8000-00000000000d', email: 'a@example.com', connection: 'Users', password: secretRefId })]));
    expect(failed.status).toBe('FAILED'); // there is no such connection, which is found after the secret has come
    const [{ count }] = await ds.query(`SELECT count(*)::int AS count FROM "agent_secret_deliveries" WHERE "organizationId" = $1`, [mine.org.organizationId]);
    expect(count).toBeGreaterThan(0);
    expect(JSON.stringify(failed)).not.toContain('marker-secret-value');
    expect(out).not.toContain('marker-secret-value');
  }, 60_000);

  it('stops in order, and goes on with the same files', async () => {
    child.kill('SIGTERM');
    expect(await ended).toBe(0);
    const waiting = await runFlow([node('say', 'core.logger', 2, { data: { a: 2 }, message: 'x', level: 'info' })]);
    await sleep(1_000);
    expect((await row(waiting)).status).toBe('QUEUED');
    start();
    expect((await end(waiting)).status).toBe('SUCCEEDED');
  }, 90_000);

  it('a second one with the same files takes the place of the first', async () => {
    const before = out.length;
    const other = child, otherEnded = ended;
    start();
    await sleep(6_000);
    expect([other.exitCode, child.exitCode]).toEqual([null, null]);
    expect(out.slice(before)).toContain('will reconnect'); // the service keeps one connection for each agent
    other.kill('SIGKILL');
    await otherEnded;
  }, 60_000);

  it('ends when it is revoked', async () => {
    await call('POST', `/agents/${agentId}/revoke`);
    expect(await ended).toBe(1);
    expect(out).toMatch(/Agent revoked by cloud|SSE stream rejected \(401\)/); // the second between two attempts to connect
  }, 60_000);
});
