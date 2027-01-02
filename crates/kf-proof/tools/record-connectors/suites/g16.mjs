/**
 * Group G16 recording suite (A5): Snowflake (3), BigQuery (3), Databricks HTTP (1).
 *
 * Decisions B1 & B2 (cannot-move.md):
 *   - Snowflake uses SNOWFLAKE_KEYPAIR (authenticator: 'SNOWFLAKE_JWT') with the
 *     static invented RSA-2048 key from ./_test-rsa-key.mjs (serialized in
 *     recordings as "$TEST_RSA_PRIVATE_KEY_PEM" for scanner safety).
 *   - Databricks records databricks.databricks_api_request (plain HTTP Bearer
 *     passthrough). databricks-query and databricks-insert-rows speak binary
 *     Thrift over HTTPS via @databricks/sql and are replaced by Databricks
 *     Statement Execution API in Rust per B2, so they are excluded here.
 */
import zlib from 'node:zlib';
import { TEST_RSA_PRIVATE_KEY } from './_test-rsa-key.mjs';
import {
  SPECIAL_TEXT,
  jsonAns,
  makeActionCases,
  makePassthroughEntry,
  withAutoCoverage,
} from '../suite-helpers.mjs';

const SF_LOGIN = jsonAns(200, {
  success: true,
  code: null,
  message: null,
  data: {
    token: 'sf_tok_invented',
    masterToken: 'sf_master_invented',
    parameters: [],
    sessionInfo: {},
  },
});
const SF_TELEMETRY = jsonAns(200, { success: true, code: null, message: null, data: {} });
const SF_LOGOUT = jsonAns(200, { success: true, code: null, message: null, data: {} });
const SF_ROW_OK = jsonAns(200, {
  success: true,
  code: null,
  message: null,
  data: {
    rowtype: [{ name: 'ID', type: 'fixed', nullable: true, scale: 0, precision: 38 }],
    rowset: [['1']],
    total: 1,
    returned: 1,
    queryId: 'q-1',
    queryResultFormat: 'json',
    parameters: [],
  },
});
const SF_ASYNC_RUNNING = jsonAns(200, {
  success: true,
  code: '333334',
  message: 'Asynchronous execution in progress.',
  data: {
    getResultUrl: '/queries/v1/query-request/q-async/result',
    queryId: 'q-async',
  },
});
const SF_STMT_FAILED = jsonAns(200, {
  success: false,
  code: '002003',
  message: 'SQL compilation error: Object does not exist',
  data: { sqlState: '42S02', errorCode: '002003' },
});
const SF_COPY_LOADED = jsonAns(200, {
  success: true,
  code: null,
  message: null,
  data: {
    rowtype: [
      { name: 'file', type: 'text', nullable: true, scale: null, precision: null },
      { name: 'status', type: 'text', nullable: true, scale: null, precision: null },
      { name: 'rows_loaded', type: 'fixed', nullable: true, scale: 0, precision: 38 },
    ],
    rowset: [['a.csv', 'LOADED', '3'], ['b.csv', 'LOADED', '4']],
    total: 2,
    returned: 2,
    queryId: 'q-copy',
    queryResultFormat: 'json',
    parameters: [],
  },
});
const SF_COPY_NO_FILES = jsonAns(200, {
  success: true,
  code: null,
  message: null,
  data: {
    rowtype: [{ name: 'status', type: 'text', nullable: true, scale: null, precision: null }],
    rowset: [['Copy executed with 0 files processed.']],
    total: 1,
    returned: 1,
    queryId: 'q-copy-0',
    queryResultFormat: 'json',
    parameters: [],
  },
});
const SF_COPY_PARTIAL = jsonAns(200, {
  success: true,
  code: null,
  message: null,
  data: {
    rowtype: [
      { name: 'file', type: 'text', nullable: true, scale: null, precision: null },
      { name: 'status', type: 'text', nullable: true, scale: null, precision: null },
      { name: 'rows_loaded', type: 'fixed', nullable: true, scale: 0, precision: 38 },
    ],
    rowset: [['a.csv', 'LOADED', '3'], ['b.csv', 'LOAD_FAILED', '0']],
    total: 2,
    returned: 2,
    queryId: 'q-copy-p',
    queryResultFormat: 'json',
    parameters: [],
  },
});
const SF_CHUNK_BODY = {
  status: 200,
  headers: [['content-type', 'application/octet-stream'], ['content-encoding', 'gzip']],
  bodyBase64: zlib.gzipSync(Buffer.from('["2"],["3"]')).toString('base64'),
};
const SF_CHUNKED_OK = jsonAns(200, {
  success: true,
  code: null,
  message: null,
  data: {
    rowtype: [{ name: 'ID', type: 'fixed', nullable: true, scale: 0, precision: 38 }],
    rowset: [['1']],
    chunks: [{ url: 'https://sf-chunks.example.com/chunk-1', rowCount: 2, uncompressedSize: 16, compressedSize: 16 }],
    chunkHeaders: {},
    total: 3,
    returned: 3,
    queryId: 'q-async',
    queryResultFormat: 'json',
    parameters: [],
  },
});

const BQ_TOKEN = jsonAns(200, { access_token: 'bq_tok_invented', expires_in: 3600, token_type: 'Bearer' });
const BQ_SA_JSON = JSON.stringify({
  type: 'service_account',
  project_id: 'kf-test-proj',
  private_key_id: 'key-1',
  private_key: TEST_RSA_PRIVATE_KEY,
  client_email: 'rec@kf-test-proj.iam.gserviceaccount.com',
  client_id: '100000000000000000001',
  token_uri: 'https://oauth2.googleapis.com/token',
});
const BQ_JOB_DONE = (jobId = 'job-1') =>
  jsonAns(200, {
    kind: 'bigquery#job',
    jobReference: { projectId: 'kf-test-proj', jobId, location: 'US' },
    status: { state: 'DONE' },
  });
const BQ_JOB_RUNNING = (jobId = 'job-1') =>
  jsonAns(200, {
    kind: 'bigquery#job',
    jobReference: { projectId: 'kf-test-proj', jobId, location: 'US' },
    status: { state: 'RUNNING' },
  });
const BQ_JOB_FAILED = (jobId = 'job-fail') =>
  jsonAns(200, {
    kind: 'bigquery#job',
    jobReference: { projectId: 'kf-test-proj', jobId, location: 'US' },
    status: {
      state: 'DONE',
      errorResult: { reason: 'invalidQuery', message: 'Syntax error at [1:1]' },
      errors: [{ reason: 'invalidQuery', message: 'Syntax error at [1:1]' }],
    },
  });
const BQ_RESULTS_OK = jsonAns(200, {
  kind: 'bigquery#getQueryResultsResponse',
  jobReference: { projectId: 'kf-test-proj', jobId: 'job-1', location: 'US' },
  jobComplete: true,
  schema: { fields: [{ name: 'id', type: 'INTEGER' }] },
  rows: [{ f: [{ v: '1' }] }],
  totalRows: '1',
});
const BQ_RESULTS_NOT_DONE = jsonAns(200, {
  kind: 'bigquery#getQueryResultsResponse',
  jobReference: { projectId: 'kf-test-proj', jobId: 'job-1', location: 'US' },
  jobComplete: false,
});
const BQ_RESULTS_PAGE1 = jsonAns(200, {
  kind: 'bigquery#getQueryResultsResponse',
  jobReference: { projectId: 'kf-test-proj', jobId: 'job-1', location: 'US' },
  jobComplete: true,
  pageToken: 'page-2',
  schema: { fields: [{ name: 'id', type: 'INTEGER' }] },
  rows: [{ f: [{ v: '1' }] }],
  totalRows: '2',
});
const BQ_RESULTS_PAGE2 = jsonAns(200, {
  kind: 'bigquery#getQueryResultsResponse',
  jobReference: { projectId: 'kf-test-proj', jobId: 'job-1', location: 'US' },
  jobComplete: true,
  schema: { fields: [{ name: 'id', type: 'INTEGER' }] },
  rows: [{ f: [{ v: '2' }] }],
  totalRows: '2',
});
const BQ_INSERT_OK = jsonAns(200, { kind: 'bigquery#tableDataInsertAllResponse' });
const BQ_INSERT_ERR = jsonAns(200, {
  kind: 'bigquery#tableDataInsertAllResponse',
  insertErrors: [{ index: 0, errors: [{ reason: 'invalid', message: 'No such field' }] }],
});
const BQ_CANCEL_OK = jsonAns(200, {
  kind: 'bigquery#jobCancelResponse',
  job: { kind: 'bigquery#job', jobReference: { projectId: 'kf-test-proj', jobId: 'job-1', location: 'US' }, status: { state: 'DONE' } },
});

const G16_COVERAGE_OVERRIDES = {
  'bigquery.bigquery-query': { values: { query: 'SELECT ? AS a, ? AS b', params: [1, 2], maxRows: 10 } },
  'bigquery.bigquery-insert-rows': { values: { dataset: 'ds', table: 'tbl', rows: [{ id: 1 }, { id: 2 }] }, coverageOpts: { skipSpecialText: true } },
  'bigquery.bigquery-load-from-gcs': { values: { dataset: 'ds', table: 'tbl', sourceUri: 'gs://my-bucket/a.csv', sourceFormat: 'CSV', writeDisposition: 'WRITE_APPEND' }, coverageOpts: { pathOnlyNoSlashNewline: true, skipSpecialText: true } },
  'snowflake.snowflake-query': { values: { query: 'SELECT ? AS id', binds: ['a', 'b'], maxRows: 10 } },
  'snowflake.snowflake-insert-rows': { values: { database: 'D', schema: 'S', table: 'T', rows: [{ ID: 1 }, { ID: 2 }] } },
  'snowflake.snowflake-copy-into': { values: { database: 'D', schema: 'S', table: 'T', stageUri: '@my_stage/path/', fileFormat: 'CSV' } },
};

export function buildSuite(runner) {
  const sfConn = {
    authType: 'SNOWFLAKE_KEYPAIR',
    creds: {
      account: 'kfaccount',
      username: 'kf_user',
      privateKey: TEST_RSA_PRIVATE_KEY,
      database: 'D',
      warehouse: 'W',
      schema: 'S',
      role: 'SYSADMIN',
    },
  };
  const bqConn = {
    authType: 'GOOGLE_SERVICE_ACCOUNT',
    creds: {
      projectId: 'kf-test-proj',
      serviceAccountJson: BQ_SA_JSON,
    },
  };
  const dbConn = {
    authType: 'DATABRICKS_PAT',
    creds: {
      host: 'dbc-a.cloud.databricks.com',
      token: 'dapi_invented_token',
      httpPath: '/sql/1.0/warehouses/a',
    },
  };

  const raw = [
    // --- databricks HTTP passthrough (1 recorded; 2 Thrift actions excluded per B2) ---
    makePassthroughEntry('databricks.databricks_api_request', dbConn),

    // --- bigquery (3) ---
    makeActionCases({
      component: 'bigquery.bigquery-query',
      connection: bqConn,
      preAnswers: [BQ_TOKEN],
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [
        {
          name: 'ordinary_query',
          inputs: { query: 'SELECT 1 AS id' },
          answers: [BQ_TOKEN, BQ_JOB_DONE(), BQ_RESULTS_OK],
        },
        {
          name: 'ordinary_poll_and_pages',
          inputs: { query: 'SELECT id FROM t', maxRows: 10 },
          answers: [BQ_TOKEN, BQ_JOB_RUNNING(), BQ_RESULTS_NOT_DONE, BQ_RESULTS_PAGE1, BQ_RESULTS_PAGE2],
        },
        {
          name: 'ordinary_write_idempotent',
          inputs: { query: 'INSERT INTO t VALUES (1)' },
          answers: [BQ_TOKEN, BQ_JOB_DONE('kf_write'), BQ_RESULTS_OK],
        },
      ],
      extraErrors: [
        {
          name: 'vendor_job_failed',
          answers: [BQ_TOKEN, BQ_JOB_FAILED(), BQ_JOB_FAILED()],
        },
        {
          name: 'vendor_statement_cancelled',
          abortAfterRequest: 2,
          answers: [BQ_TOKEN, BQ_JOB_RUNNING(), BQ_CANCEL_OK, BQ_RESULTS_NOT_DONE],
        },
        {
          name: 'vendor_never_done_limit',
          inputs: { query: 'INSERT INTO t VALUES (1)' },
          answers: [
            BQ_TOKEN,
            ...Array.from({ length: 100 }, () => [
              jsonAns(409, { error: { code: 409, message: 'Already Exists' } }),
              BQ_JOB_FAILED(),
            ]).flat(),
          ],
        },
      ],
    }),
    makeActionCases({
      component: 'bigquery.bigquery-insert-rows',
      connection: bqConn,
      preAnswers: [BQ_TOKEN],
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [
        {
          name: 'ordinary_insert',
          inputs: { dataset: 'ds', table: 'tbl', rows: [{ id: 1 }] },
          answers: [BQ_TOKEN, BQ_INSERT_OK],
        },
        {
          name: 'ordinary_special_text',
          inputs: { dataset: 'ds', table: 'tbl', rows: [{ id: 1, note: SPECIAL_TEXT }] },
          answers: [BQ_TOKEN, BQ_INSERT_OK],
        },
      ],
      extraErrors: [
        { name: 'vendor_insert_errors', answers: [BQ_TOKEN, BQ_INSERT_ERR, BQ_INSERT_ERR, BQ_INSERT_ERR, BQ_INSERT_ERR] },
      ],
    }),
    makeActionCases({
      component: 'bigquery.bigquery-load-from-gcs',
      connection: bqConn,
      preAnswers: [BQ_TOKEN],
      rateLimitRetries: 3,
      serverErrorRetries: 3,
      ordinary: [
        {
          name: 'ordinary_load_poll_done',
          inputs: {
            dataset: 'ds',
            table: 'tbl',
            sourceUri: 'gs://my-bucket/a.csv',
            sourceFormat: 'CSV',
            writeDisposition: 'WRITE_APPEND',
          },
          answers: [BQ_TOKEN, BQ_JOB_RUNNING('load-1'), BQ_JOB_RUNNING('load-1'), BQ_JOB_DONE('load-1')],
        },
        {
          name: 'ordinary_special_text',
          inputs: {
            dataset: 'ds',
            table: 'tbl',
            sourceUri: 'gs://my-bucket/Café🚀"a&b%20.csv',
            sourceFormat: 'CSV',
            writeDisposition: 'WRITE_APPEND',
          },
          answers: [BQ_TOKEN, BQ_JOB_DONE('load-sp'), BQ_JOB_DONE('load-sp')],
        },
      ],
      extraErrors: [
        {
          name: 'vendor_load_job_failed',
          answers: [BQ_TOKEN, BQ_JOB_RUNNING('load-fail'), BQ_JOB_FAILED('load-fail')],
        },
      ],
    }),

    // --- snowflake (3) ---
    makeActionCases({
      component: 'snowflake.snowflake-query',
      connection: sfConn,
      preAnswers: [SF_LOGIN, SF_TELEMETRY],
      rateLimitRetries: 7,
      serverErrorRetries: 7,
      ordinary: [
        {
          name: 'ordinary_query',
          inputs: { query: 'SELECT 1 AS id', maxRows: 10 },
          answers: [SF_LOGIN, SF_TELEMETRY, SF_ROW_OK, SF_LOGOUT],
        },
        {
          name: 'ordinary_poll_and_pages',
          inputs: { query: 'SELECT id FROM t', maxRows: 10 },
          answers: [SF_LOGIN, SF_TELEMETRY, SF_ASYNC_RUNNING, SF_CHUNKED_OK, SF_CHUNK_BODY, SF_LOGOUT],
        },
      ],
      extraErrors: [
        {
          name: 'vendor_statement_failed',
          answers: [SF_LOGIN, SF_TELEMETRY, SF_STMT_FAILED, SF_LOGOUT],
        },
        {
          name: 'vendor_statement_cancelled',
          answers: [SF_LOGIN, SF_TELEMETRY, SF_ASYNC_RUNNING, SF_LOGOUT, SF_STMT_FAILED, SF_LOGOUT],
        },
      ],
    }),
    makeActionCases({
      component: 'snowflake.snowflake-insert-rows',
      connection: sfConn,
      preAnswers: [SF_LOGIN, SF_TELEMETRY],
      rateLimitRetries: 7,
      serverErrorRetries: 7,
      ordinary: [{
        name: 'ordinary_insert',
        inputs: { database: 'D', schema: 'S', table: 'T', rows: [{ ID: 1 }] },
        answers: [SF_LOGIN, SF_TELEMETRY, SF_ROW_OK, SF_LOGOUT],
      }],
    }),
    makeActionCases({
      component: 'snowflake.snowflake-copy-into',
      connection: sfConn,
      preAnswers: [SF_LOGIN, SF_TELEMETRY],
      rateLimitRetries: 7,
      serverErrorRetries: 7,
      ordinary: [
        {
          name: 'ordinary_copy_loaded',
          inputs: { database: 'D', schema: 'S', table: 'T', stageUri: '@my_stage/path/', fileFormat: 'CSV' },
          answers: [SF_LOGIN, SF_TELEMETRY, SF_COPY_LOADED, SF_LOGOUT],
        },
        {
          name: 'ordinary_copy_no_files',
          inputs: { database: 'D', schema: 'S', table: 'T', stageUri: '@my_stage/empty/', fileFormat: 'CSV' },
          answers: [SF_LOGIN, SF_TELEMETRY, SF_COPY_NO_FILES, SF_LOGOUT],
        },
        {
          name: 'ordinary_copy_partial',
          inputs: { database: 'D', schema: 'S', table: 'T', stageUri: '@my_stage/partial/', fileFormat: 'CSV' },
          answers: [SF_LOGIN, SF_TELEMETRY, SF_COPY_PARTIAL, SF_LOGOUT],
        },
      ],
    }),
  ];

  const abortByCompCase = new Map([
    ['bigquery.bigquery-query::vendor_statement_cancelled', 2],
    ['snowflake.snowflake-query::vendor_statement_cancelled', 3],
  ]);

  return raw.map((spec) => {
    const res = withAutoCoverage(spec, runner, G16_COVERAGE_OVERRIDES[spec.component]);
    for (const c of res.cases) {
      const a = abortByCompCase.get(`${spec.component}::${c.name}`);
      if (a !== undefined) c.abortAfterRequest = a;
      // BigQuery retries unreadable empty-body 200 (nothing) 4x total.
      if (spec.component.startsWith('bigquery.') && c.name === 'unreadable_nothing') {
        const last = c.preparedAnswers[c.preparedAnswers.length - 1];
        c.preparedAnswers = [...c.preparedAnswers, last, last, last];
      }
      // Snowflake calls POST /session?delete=true in finally on standard errors & unreadable answers.
      // insert-rows and copy-into use executeAsync (streamResult: false), where snowflake-sdk's
      // createFnFetchRows calls context.refresh() on errors without sqlState and re-sends query-request.
      if (
        spec.component.startsWith('snowflake.') &&
        ((c.kind === 'vendor error' && c.name.startsWith('vendor_err_')) || c.kind === 'unreadable answer')
      ) {
        if (spec.component === 'snowflake.snowflake-insert-rows' || spec.component === 'snowflake.snowflake-copy-into') {
          const errTail = c.preparedAnswers.slice(2);
          c.preparedAnswers = [...c.preparedAnswers.slice(0, 2), ...errTail, ...errTail, SF_LOGOUT];
        } else {
          c.preparedAnswers = [...c.preparedAnswers, SF_LOGOUT];
        }
      }
    }
    return res;
  });
}
