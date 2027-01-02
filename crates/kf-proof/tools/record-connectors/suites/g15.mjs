/**
 * Group G15 recording suite (A4): 3 HTTP Azure/GCP vendors, 14 actions.
 *   azure-blob (5), azure-cosmos-db (4), gcs (5).
 * Note: pubsub.pubsub-publish (1) uses @google-cloud/pubsub gRPC-only with no
 * REST override, so it is excluded per A4 ("where only HTTP is used").
 */
import { TEST_RSA_PRIVATE_KEY } from './_test-rsa-key.mjs';
import { SPECIAL_TEXT, binAns, emptyAns, jsonAns, makeActionCases, textAns, withAutoCoverage } from '../suite-helpers.mjs';

const SAMPLE_FILE = {
  handleType: 'file',
  bytes: Buffer.from('hi!', 'utf8').toString('base64'),
  filename: 'hello.txt',
  mimeType: 'text/plain',
  sizeBytes: 3,
};

const AZ_LIST_XML = '<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint="https://abc.blob.core.windows.net/" ContainerName="c"><Blobs><Blob><Name>a.txt</Name><Properties><Last-Modified>Thu, 01 Jan 2026 00:00:00 GMT</Last-Modified><Etag>0x8CB171BA9E94B0B</Etag><Content-Length>3</Content-Length><Content-Type>text/plain</Content-Type></Properties></Blob></Blobs><NextMarker /></EnumerationResults>';
const AZ_HDR = [['x-ms-request-id', 'req-1'], ['x-ms-version', '2025-05-05']];
const AZ_BLOB_HDR = [['etag', '"0x8CB171BA9E94B0B"'], ['last-modified', 'Thu, 01 Jan 2026 00:00:00 GMT'], ['content-length', '3'], ...AZ_HDR];

const COSMOS_ACCT = jsonAns(200, {
  writableLocations: [{ name: 'West US', databaseAccountEndpoint: 'https://acme-westus.documents.azure.com:443/' }],
  readableLocations: [{ name: 'West US', databaseAccountEndpoint: 'https://acme-westus.documents.azure.com:443/' }],
  enableMultipleWriteLocations: false,
  userReplicationPolicy: { defaultConsistencyLevel: 'Session' },
});
const COSMOS_DB_LIST = jsonAns(200, { _rid: '', Databases: [{ id: 'db1', _rid: 'r1==', _self: 'dbs/r1==/', _etag: '"e"', _ts: 1700000000 }], _count: 1 });
const COSMOS_COLL_LIST = jsonAns(200, { _rid: 'r1==', DocumentCollections: [{ id: 'col1', _rid: 'c1==', _self: 'dbs/r1==/colls/c1==/', _etag: '"e"', _ts: 1700000000, partitionKey: { paths: ['/id'], kind: 'Hash' } }], _count: 1 });
const COSMOS_COLL = jsonAns(200, { id: 'col1', _rid: 'c1==', _self: 'dbs/r1==/colls/c1==/', _etag: '"e"', _ts: 1700000000, partitionKey: { paths: ['/id'], kind: 'Hash' } });
const COSMOS_ITEM = jsonAns(201, { id: '1', _rid: 'd9RzAJRFKgwBAAAAAAAAAA==', _self: 'dbs/r1==/colls/c1==/docs/d9RzAJRFKgwBAAAAAAAAAA==/', _etag: '"e"', _ts: 1459216987 });
const COSMOS_QUERY = jsonAns(200, { _rid: 'c1==', Documents: [{ id: '1', name: 'Ada' }], _count: 1 });

const GCS_TOKEN = jsonAns(200, { access_token: 'gcs_tok_invented', expires_in: 3600, token_type: 'Bearer' });
const GCS_SA_JSON = JSON.stringify({
  type: 'service_account',
  project_id: 'kf-test-proj',
  private_key_id: 'key-1',
  private_key: TEST_RSA_PRIVATE_KEY,
  client_email: 'rec@kf-test-proj.iam.gserviceaccount.com',
  client_id: '100000000000000000001',
  token_uri: 'https://oauth2.googleapis.com/token',
});

const G15_COVERAGE_OVERRIDES = {
  'azure-blob.azure_blob_delete': { specialTextField: 'blobName' },
  'azure-blob.azure_blob_download': { specialTextField: 'blobName' },
  'azure-blob.azure_blob_list': { specialTextField: 'prefix' },
  'azure-blob.azure_blob_signed_url': {
    values: { permissions: 'rw', expiresInSeconds: 600 },
    specialTextField: 'blobName',
    skipVendorErrors: true,
    skipUnreadable: true,
  },
  'azure-blob.azure_blob_upload': { values: { container: 'c', blobName: 'a.txt', file: SAMPLE_FILE }, specialTextField: 'blobName' },
  'azure-cosmos-db.azure_cosmos_create_item': { values: { databaseId: 'db1', containerId: 'col1', item: '{"id":"1"}' } },
  'azure-cosmos-db.azure_cosmos_list_containers': { values: { databaseId: 'db1' }, coverageOpts: { skipSpecialText: true } },
  'azure-cosmos-db.azure_cosmos_query_items': { values: { databaseId: 'db1', containerId: 'col1', query: 'SELECT * FROM c', parameters: '{"@a":"1"}', partitionKey: 'pk1', partitionKeyType: 'Text', maxItems: 10 } },
  'gcs.gcs-copy-object': { specialTextField: 'sourceObject' },
  'gcs.gcs-delete-object': { specialTextField: 'objectName' },
  'gcs.gcs-get-object': { specialTextField: 'objectName' },
  'gcs.gcs-list-objects': { specialTextField: 'prefix' },
  'gcs.gcs-upload-object': { values: { bucket: 'bbb', objectName: 'o', file: SAMPLE_FILE }, specialTextField: 'objectName' },
};

export function buildSuite(runner) {
  const azBlobConn = {
    authType: 'AZURE_BLOB_KEY',
    creds: {
      accountName: 'abc',
      accountKey: Buffer.from('invented-key-32-bytes-0000000000').toString('base64'),
    },
  };
  const cosmosConn = {
    authType: 'AZURE_COSMOS_KEY',
    creds: {
      endpoint: 'https://acme.documents.azure.com:443/',
      key: Buffer.from('invented-cosmos-key-32-bytes-000').toString('base64'),
    },
  };
  const gcsConn = {
    authType: 'GOOGLE_SERVICE_ACCOUNT',
    creds: {
      projectId: 'kf-test-proj',
      serviceAccountJson: GCS_SA_JSON,
    },
  };

  const raw = [
    // --- azure-blob (5) ---
    makeActionCases({
      component: 'azure-blob.azure_blob_delete',
      connection: azBlobConn,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { container: 'c', blobName: 'a.txt' },
        answers: [emptyAns(202, AZ_HDR)],
      }],
    }),
    makeActionCases({
      component: 'azure-blob.azure_blob_download',
      connection: azBlobConn,
      preAnswers: [emptyAns(200, AZ_BLOB_HDR), emptyAns(200, AZ_BLOB_HDR)],
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_download',
        inputs: { container: 'c', blobName: 'a.txt' },
        answers: [
          emptyAns(200, AZ_BLOB_HDR),
          emptyAns(200, AZ_BLOB_HDR),
          binAns(200, Buffer.from('hi!'), 'text/plain', AZ_BLOB_HDR),
        ],
      }],
    }),
    makeActionCases({
      component: 'azure-blob.azure_blob_list',
      connection: azBlobConn,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { container: 'c' },
        answers: [textAns(200, AZ_LIST_XML, 'application/xml', AZ_HDR)],
      }],
    }),
    makeActionCases({
      component: 'azure-blob.azure_blob_signed_url',
      connection: azBlobConn,
      skipUnreadable: true,
      ordinary: [{
        name: 'ordinary_sign',
        inputs: { container: 'c', blobName: 'a.txt' },
        answers: [],
      }],
    }),
    makeActionCases({
      component: 'azure-blob.azure_blob_upload',
      connection: azBlobConn,
      serverErrorRetries: 3,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { container: 'c', blobName: 'a.txt', file: SAMPLE_FILE },
        answers: [emptyAns(201, AZ_BLOB_HDR)],
      }],
    }),

    // --- azure-cosmos-db (4) ---
    makeActionCases({
      component: 'azure-cosmos-db.azure_cosmos_create_item',
      connection: cosmosConn,
      preAnswers: [COSMOS_ACCT, COSMOS_COLL],
      rateLimitRetries: 9,
      ordinary: [
        {
          name: 'ordinary_create',
          inputs: { databaseId: 'db1', containerId: 'col1', item: '{"id":"1"}' },
          answers: [COSMOS_ACCT, COSMOS_COLL, COSMOS_ITEM],
        },
        {
          name: 'ordinary_special_text',
          inputs: { databaseId: 'db1', containerId: 'col1', item: JSON.stringify({ id: '1', note: SPECIAL_TEXT }, null, 2) },
          answers: [COSMOS_ACCT, COSMOS_COLL, COSMOS_ITEM],
        },
      ],
    }),
    makeActionCases({
      component: 'azure-cosmos-db.azure_cosmos_list_containers',
      connection: cosmosConn,
      preAnswers: [COSMOS_ACCT],
      rateLimitRetries: 9,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { databaseId: 'db1' },
        answers: [COSMOS_ACCT, COSMOS_COLL_LIST],
      }],
    }),
    makeActionCases({
      component: 'azure-cosmos-db.azure_cosmos_list_databases',
      connection: cosmosConn,
      preAnswers: [COSMOS_ACCT],
      rateLimitRetries: 9,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [COSMOS_ACCT, COSMOS_DB_LIST],
      }],
    }),
    makeActionCases({
      component: 'azure-cosmos-db.azure_cosmos_query_items',
      connection: cosmosConn,
      preAnswers: [COSMOS_ACCT, COSMOS_ACCT],
      rateLimitRetries: 19,
      serverErrorRetries: 1,
      ordinary: [{
        name: 'ordinary_query',
        inputs: { databaseId: 'db1', containerId: 'col1', query: 'SELECT * FROM c' },
        answers: [COSMOS_ACCT, COSMOS_ACCT, COSMOS_QUERY, COSMOS_QUERY],
      }],
    }),

    // --- gcs (5) ---
    makeActionCases({
      component: 'gcs.gcs-copy-object',
      connection: gcsConn,
      preAnswers: [GCS_TOKEN],
      ordinary: [{
        name: 'ordinary_copy',
        inputs: { sourceBucket: 'b1', sourceObject: 'a.txt', destBucket: 'b2', destObject: 'b.txt' },
        answers: [GCS_TOKEN, jsonAns(200, { kind: 'storage#rewriteResponse', totalBytesRewritten: '3', objectSize: '3', done: true, resource: { name: 'b.txt', bucket: 'b2', generation: '1', size: '3' } })],
      }],
    }),
    makeActionCases({
      component: 'gcs.gcs-delete-object',
      connection: gcsConn,
      preAnswers: [GCS_TOKEN],
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { bucket: 'bbb', objectName: 'o' },
        answers: [GCS_TOKEN, emptyAns(204)],
      }],
      extraErrors: [
        {
          name: 'vendor_err_403',
          answers: [GCS_TOKEN, jsonAns(403, { error: { code: 403, message: 'Caller does not have storage.objects.delete access to the Google Cloud Storage object.' } })],
        },
        {
          name: 'vendor_err_404',
          answers: [GCS_TOKEN, jsonAns(404, { error: { code: 404, message: 'No such object: bbb/o' } })],
        },
      ],
    }),
    makeActionCases({
      component: 'gcs.gcs-get-object',
      connection: gcsConn,
      preAnswers: [GCS_TOKEN],
      rateLimitRetries: 2,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { bucket: 'bbb', objectName: 'o' },
        answers: [
          GCS_TOKEN,
          jsonAns(200, { kind: 'storage#object', name: 'o', bucket: 'bbb', contentType: 'text/plain', size: '3' }),
          binAns(200, Buffer.from('hi!'), 'text/plain'),
        ],
      }],
    }),
    makeActionCases({
      component: 'gcs.gcs-list-objects',
      connection: gcsConn,
      preAnswers: [GCS_TOKEN],
      rateLimitRetries: 2,
      serverErrorRetries: 2,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { bucket: 'bbb' },
        answers: [GCS_TOKEN, jsonAns(200, { kind: 'storage#objects', items: [{ name: 'o', bucket: 'bbb', size: '3' }] })],
      }],
    }),
    makeActionCases({
      component: 'gcs.gcs-upload-object',
      connection: gcsConn,
      preAnswers: [GCS_TOKEN],
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { bucket: 'bbb', objectName: 'o', file: SAMPLE_FILE },
        answers: [GCS_TOKEN, jsonAns(200, { kind: 'storage#object', name: 'o', bucket: 'bbb', generation: '1', size: '3', md5Hash: 'kAFQmDzST7DWlj99KOF/cg==', crc32c: 'NksrfQ==' })],
      }],
    }),
  ];

  return raw.map((spec) => {
    const res = withAutoCoverage(spec, runner, G15_COVERAGE_OVERRIDES[spec.component]);
    if (spec.component === 'azure-blob.azure_blob_signed_url') {
      // Pure local SAS signing: zero HTTP requests, so vendor error cases do not apply.
      res.cases = res.cases.filter((c) => c.kind !== 'vendor error');
    }
    if (spec.component === 'azure-cosmos-db.azure_cosmos_query_items') {
      // Cosmos SDK dispatches the query POST twice (query + query retry/plan path).
      for (const c of res.cases) {
        if (c.name === 'vendor_err_401' || c.kind === 'unreadable answer') {
          c.preparedAnswers = [...c.preparedAnswers, c.preparedAnswers[c.preparedAnswers.length - 1]];
        }
      }
    }
    if (spec.component === 'gcs.gcs-get-object') {
      // empty_obj and other pass the metadata GET and proceed to ?alt=media; nothing/no_content retry 2x.
      for (const c of res.cases) {
        if (c.name === 'unreadable_empty_obj' || c.name === 'unreadable_other') {
          c.preparedAnswers = [...c.preparedAnswers, c.preparedAnswers[c.preparedAnswers.length - 1]];
        } else if (c.name === 'unreadable_nothing' || c.name === 'unreadable_no_content') {
          const last = c.preparedAnswers[c.preparedAnswers.length - 1];
          c.preparedAnswers = [...c.preparedAnswers, last, last];
        }
      }
    }
    if (spec.component === 'gcs.gcs-list-objects') {
      // nothing/no_content retry 2x in @google-cloud/storage.
      for (const c of res.cases) {
        if (c.name === 'unreadable_nothing' || c.name === 'unreadable_no_content') {
          const last = c.preparedAnswers[c.preparedAnswers.length - 1];
          c.preparedAnswers = [...c.preparedAnswers, last, last];
        }
      }
    }
    return res;
  });
}
