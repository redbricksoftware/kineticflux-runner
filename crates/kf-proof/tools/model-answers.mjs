// The real clients of the Node runner for language models against scripted answers. Cases on stdin: [{provider, model, call, script}], where
// `call` is chat, tools or extract, and each answer of the script is [status, headers, body], "CLOSE" or "HALF".
// Gives [{requests, text | error, status, retryable, retryAfterMs}].
import http from 'node:http';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const load = (rel) => import(pathToFileURL(path.join(process.env.KF_NODE_RUNNER_DIST, 'components/llm', rel)).href);
const { AnthropicClient } = await load('anthropic.client.js');
const { OpenAIClient } = await load('openai.client.js');
const { MistralClient } = await load('mistral.client.js');
const { GeminiClient } = await load('gemini.client.js');
const { OllamaClient } = await load('ollama.client.js');

const embed = Object.fromEntries(await Promise.all(['openai', 'cohere', 'ollama'].map(async (name) => [name, (await load(`../embedding/${name}.client.js`)).embed])));

let script = [];
let requests = 0;
const server = http.createServer((request, response) => {
  requests++;
  request.resume().on('end', () => {
    const answer = script.shift() ?? [418, {}, 'one too many'];
    if (answer === 'CLOSE') return request.socket.destroy();
    if (answer === 'HALF') {
      response.writeHead(200, { 'content-type': 'application/json', 'content-length': 100 });
      return response.write('{"id"', () => setTimeout(() => request.socket.destroy(), 20));
    }
    const [status, headers, body] = answer;
    response.writeHead(status, { 'content-type': 'application/json', connection: 'close', ...headers });
    response.end(typeof body === 'string' ? body : JSON.stringify(body));
  });
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
const origin = `http://127.0.0.1:${server.address().port}`;
const real = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const to = (url) => String(url).replace(/^https:\/\/[^/]+/, origin);
  return input instanceof Request ? real(new Request(to(input.url), input), init) : real(to(input), init);
};
const timer = globalThis.setTimeout;
globalThis.setTimeout = (run, ms, ...rest) => timer(run, ms > 300 && ms < 70_000 ? 5 : ms, ...rest);

const clients = {
  anthropic: (model) => new AnthropicClient(model, 'sk-ant-invented-000'),
  openai: (model) => new OpenAIClient(model, 'sk-invented-000'),
  mistral: (model) => new MistralClient(model, 'invented-000'),
  gemini: (model) => new GeminiClient(model, 'invented-000'),
  ollama: (model) => new OllamaClient(model, origin),
};
const results = [];
for (const one of JSON.parse(readFileSync(0, 'utf8'))) {
  script = [...one.script];
  requests = 0;
  const opts = { signal: new AbortController().signal };
  const client = one.call === 'embed' ? undefined : clients[one.provider](one.model);
  const messages = [{ role: 'user', text: 'Hi' }];
  const tool = { name: 'look', description: 'Looks', inputSchema: { type: 'object', properties: {} } };
  try {
    if (one.call === 'embed') {
      const { vectors } = await embed[one.provider]({ model: one.model, texts: ['Hi'], apiKey: 'sk-invented-000', baseUrl: origin, ...opts });
      results.push({ requests, text: JSON.stringify(vectors), calls: 0 });
      continue;
    }
    const answer = one.call === 'extract' ? await client.extractJson(messages, { type: 'object', properties: { a: { type: 'number' } }, required: ['a'], additionalProperties: false }, opts) : await client.chat(messages, one.call === 'tools' ? [tool] : [], opts);
    results.push({ requests, text: one.call === 'extract' ? JSON.stringify(answer.data) : (answer.text ?? null), calls: answer.toolCalls?.length ?? 0 });
  } catch (error) {
    results.push({ requests, error: error.message, status: error.statusCode ?? null, retryable: error.retryable ?? false, retryAfterMs: error.retryAfterMs ?? null });
  }
}
process.stdout.write(JSON.stringify(results), () => process.exit(0));
