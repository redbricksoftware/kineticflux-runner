#!/usr/bin/env node
// Offline value-conversion reference harness for Job 17(e):
// Runs real `snowflake-sdk` `column.js` and `@databricks/sql` `convertThriftValue`
// (plus `_shared.ts` `readDecimal` / `readBigints` logic) against every type.
// Zero network access required.

import { createRequire } from 'node:module';
import path from 'node:path';
import { nodeRunnerDist } from './node-runner.mjs';
const require = createRequire(import.meta.url);

const runnerNm = path.join(nodeRunnerDist, '../node_modules');
const Column = require(`${runnerNm}/snowflake-sdk/dist/lib/connection/result/column.js`);
const dbUtils = require(`${runnerNm}/@databricks/sql/dist/result/utils`);
const { TTypeId } = require(`${runnerNm}/@databricks/sql/thrift/TCLIService_types`);

const sfParams = {
  DATE_OUTPUT_FORMAT: 'YYYY-MM-DD',
  TIME_OUTPUT_FORMAT: 'HH24:MI:SS',
  TIMESTAMP_OUTPUT_FORMAT: 'YYYY-MM-DD HH24:MI:SS.FF3 TZHTZM',
  TIMESTAMP_NTZ_OUTPUT_FORMAT: 'YYYY-MM-DD HH24:MI:SS.FF3',
  TIMESTAMP_LTZ_OUTPUT_FORMAT: '',
  TIMESTAMP_TZ_OUTPUT_FORMAT: '',
  TIMEZONE: 'UTC',
  BINARY_OUTPUT_FORMAT: 'HEX',
  JS_TREAT_INTEGER_AS_BIGINT: false,
};

const sfCases = [
  ['date', 0, '19723'],
  ['date', 0, '0'],
  ['date', 0, '-1'],
  ['time', 0, '45296'],
  ['time', 3, '45296.123'],
  ['time', 9, '45296.123456789'],
  ['timestamp_ntz', 9, '1704067200.123456789'],
  ['timestamp_ntz', 3, '1704067200.123'],
  ['timestamp_ntz', 0, '1704067200'],
  ['timestamp_ntz', 3, '-0.100'],
  ['timestamp_ltz', 9, '1704067200.123456789'],
  ['timestamp_tz', 9, '1704067200.123456789 1920'],
  ['timestamp_tz', 3, '1704067200.500 960'],
  ['fixed', 0, '42'],
  ['fixed', 0, '-9007199254740991'],
  ['fixed', 0, '9007199254740993'],
  ['fixed', 2, '123.45'],
  ['fixed', 2, '123.00'],
  ['real', 0, '3.14'],
  ['real', 0, '3.0'],
  ['real', 0, '-0.0'],
  ['real', 0, 'NaN'],
  ['real', 0, 'inf'],
  ['real', 0, '-inf'],
  ['real', 0, 'Infinity'],
  ['boolean', 0, 'true'],
  ['boolean', 0, 'false'],
  ['boolean', 0, '1'],
  ['boolean', 0, '0'],
  ['variant', 0, '{"a":1}'],
  ['object', 0, '{"k":"v"}'],
  ['array', 0, '[1,2]'],
  ['binary', 0, '48656C6C6F'],
  ['text', 0, 'hello'],
  ['text', 0, null],
];

const sfOut = [];
for (const [type, scale, raw] of sfCases) {
  const col = new Column({
    columnMetadata: { name: 'C', type, scale, nullable: true, precision: 38 },
    index: 0,
    statementParameters: sfParams,
    resultVersion: '1',
    onPrecisionLoss: () => {},
    onNonJsonCompliantVariant: () => {},
  });
  const row = { values: [raw], _arrayProcessedColumns: {} };
  const val = col._getRowValue(row);
  // JSON round-trip matches what the runner returns across vertex boundaries.
  sfOut.push({ type, scale, raw, node: JSON.parse(JSON.stringify(val)) });
}

// Mirrors `runner/src/connectors/databricks/_shared.ts::readBigints` & `readDecimal`.
function readBigints(value) {
  if (typeof value === 'bigint') return Number.isSafeInteger(Number(value)) ? Number(value) : value.toString();
  if (Array.isArray(value)) return value.map(readBigints);
  if (typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype) {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = readBigints(v);
    return out;
  }
  return value;
}

function readDecimal(value) {
  if (typeof value !== 'string') return readBigints(value);
  const digits = value.replace(/^-?[0.]*/, '').replace('.', '');
  const isExact = /^\d{0,15}0*$/.test(digits) || (/^-?\d+(\.0*)?$/.test(value) && Number.isSafeInteger(Number(value)));
  return isExact ? Number(value) : value;
}

const dbCases = [
  ['BOOLEAN', TTypeId.BOOLEAN_TYPE, true, false],
  ['TINYINT', TTypeId.TINYINT_TYPE, 7, false],
  ['SMALLINT', TTypeId.SMALLINT_TYPE, -12, false],
  ['INT', TTypeId.INT_TYPE, 42, false],
  ['BIGINT_safe', TTypeId.BIGINT_TYPE, 9007199254740991n, false],
  ['BIGINT_unsafe', TTypeId.BIGINT_TYPE, 9007199254740993n, false],
  ['FLOAT_norm', TTypeId.FLOAT_TYPE, 1.5, false],
  ['DOUBLE_int', TTypeId.DOUBLE_TYPE, 1.0, false],
  ['DOUBLE_neg0', TTypeId.DOUBLE_TYPE, -0.0, false],
  ['FLOAT_nan', TTypeId.FLOAT_TYPE, NaN, false],
  ['DOUBLE_inf', TTypeId.DOUBLE_TYPE, Infinity, false],
  ['DOUBLE_ninf', TTypeId.DOUBLE_TYPE, -Infinity, false],
  ['DECIMAL_exact', TTypeId.DECIMAL_TYPE, '123.45', true],
  ['DECIMAL_int', TTypeId.DECIMAL_TYPE, '123.00', true],
  ['DECIMAL_15sig', TTypeId.DECIMAL_TYPE, '123456789012345', true],
  ['DECIMAL_16sig', TTypeId.DECIMAL_TYPE, '1234567890123456', true],
  ['DECIMAL_1e16', TTypeId.DECIMAL_TYPE, '10000000000000000', true],
  ['DECIMAL_maxsafe', TTypeId.DECIMAL_TYPE, '9007199254740991.00', true],
  ['DECIMAL_neg_long', TTypeId.DECIMAL_TYPE, '-0.000123456789012345', true],
  ['DECIMAL_20d', TTypeId.DECIMAL_TYPE, '12345678901234567890', true],
  ['DATE_iso', TTypeId.DATE_TYPE, '2024-01-01', false],
  ['DATE_arrow', TTypeId.DATE_TYPE, new Date('2024-01-01T00:00:00.000Z'), false],
  ['TIMESTAMP_iso', TTypeId.TIMESTAMP_TYPE, '2024-01-01 12:34:56.789', false],
  ['BINARY', TTypeId.BINARY_TYPE, Buffer.from('Hello'), false],
  ['ARRAY', TTypeId.ARRAY_TYPE, '[1,2]', false],
  ['MAP', TTypeId.MAP_TYPE, '{"a":1}', false],
  ['STRUCT', TTypeId.STRUCT_TYPE, '{"x":true,"n":9007199254740993}', false],
  ['INTERVAL_YM', TTypeId.INTERVAL_YEAR_MONTH_TYPE, '1-2', false],
  ['INTERVAL_DT', TTypeId.INTERVAL_DAY_TIME_TYPE, '1 02:03:04.000000000', false],
  ['STRING', TTypeId.STRING_TYPE, 'hello', false],
  ['NULL', TTypeId.NULL_TYPE, null, false],
];

const dbOut = [];
for (const [label, tid, raw, isDec] of dbCases) {
  // Match Node runner's `preserveBigNumericPrecision: true`: bypass `convertThriftValue` for BIGINT.
  const conv = isDec
    ? readDecimal(raw)
    : tid === TTypeId.BIGINT_TYPE
      ? readBigints(raw)
      : readBigints(dbUtils.convertThriftValue({ type: tid }, raw));
  dbOut.push({ label, node: JSON.parse(JSON.stringify(conv)) });
}

console.log(JSON.stringify({ snowflake: sfOut, databricks: dbOut }, null, 2));
