import { writeFileSync } from 'node:fs';
import { nodeRunnerDist } from './node-runner.mjs';

const {
  repeatSafetyOfSql,
  mayApplyInPart,
  changesOneRow,
  repeatSafetyOfHttpRequest,
} = await import(
  `${nodeRunnerDist}/../node_modules/@kineticflux/shared-dto/dist/engine-helpers/repeatSafetyPure.js`
);

let s = 20261231;
const r = (n) => {
  s = (s * 1103515245 + 12345) & 0x7fffffff;
  return (s >> 8) % n;
};
const p = (a) => a[r(a.length)];
const T = [
  'select', 'SELECT *', 'from t', 'with x as (', 'insert into t', 'values (1)', '(1,2)',
  'update t set a=1', 'delete from t', 'count(', 'count (', 'my_fn(', 'my_fn/*x*/(',
  'safe.sum(', '"f"(', 'f\u00e9(', ')', '(', ',', ';', "'a'", "'it''s'", '"q"', '`b`',
  '[c d]', "[c'd]", '-- hi\n', '--hi\n', "-- it's\n", '/* c */', '/*! c */', '/* a /* b */',
  '/*+ h */', '# x\n', '#', '$$', '$a$', '$1', '::text', '->>', 'do nothing',
  'do update set a=2', 'do something', 'on conflict (a)', 'returning id', 'into',
  'into t (a)', 'into s.t(a)', 'call p()', 'begin', 'commit', 'drop table a, b',
  'create table a (b int)', 'create view v as select 1', 'truncate t', 'now()',
  "nextval('s')", '\\', '\n', '\t', '\u00a0', '\u2003', '\v', 'explain', 'show tables',
  'table t', 'where a in (1)', 'exists(select 1)', '{{x}}', 'x', '1', '=', 'a.b.count(',
  'dbo.count(', '"""', "'''", 'merge', 'replace into t', 'İ', 'ſelect', '\u212a',
  'nocount', 'concurrently', 'safe.my(', 'int#(', 'count#c\n(',
];
const st = [
  'select ', 'SELECT ', 'insert into t ', 'update t ', 'with ', '', 'create ',
  '( select ', 'drop ', 'delete ',
];
const sql = [];
for (let i = 0; i < 6000; i++) {
  let q = p(st);
  const n = 1 + r(7);
  for (let k = 0; k < n; k++) q += p(T) + (r(4) ? ' ' : '');
  sql.push(q);
}
const M = ['GET', 'get', 'POST', 'PUT', 'DELETE', 'HEAD', 'TRACE', 'PATCH', 'OPTIONS', 'query', ' GET'];
const H = ['X-HTTP-Method-Override', 'x-method-override', 'X-Method', 'x-http-method', 'X-Other'];
const V = ['', 'GET', 'POST', ' ', 'delete', 'get '];
const U = [
  'https://a.b/c', 'https://a.b/c?_method=POST', 'https://a.b/?_METHOD=get', '?_method=PUT',
  'https://a.b/?a=1&_method=%50OST#x', 'not a url?_method=DELETE#q', 'https://a.b/#?_method=POST',
  '', 'https://a.b/?_method=+', 'https://a.b/?_method',
];
const http = [];
for (let i = 0; i < 600; i++) http.push([p(M), p(U), r(2) ? { [p(H)]: p(V) } : {}]);

const out = JSON.stringify({
  sql: sql.map((q) => [q, repeatSafetyOfSql(q), mayApplyInPart(q), changesOneRow(q)]),
  http: http.map(([m, u, h]) => [m, u, h, repeatSafetyOfHttpRequest(m, { url: u, headers: h })]),
});
if (process.argv[2]) {
  writeFileSync(process.argv[2], out);
} else {
  process.stdout.write(out);
}
