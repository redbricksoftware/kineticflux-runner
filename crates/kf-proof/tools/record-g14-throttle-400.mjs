// Record real Node runner behavior on AWS HTTP 400 throttling responses across all 8 G14 services,
// plus `retryOnlyWhenThrottled` single-attempt guarantees on non-throttling 400 / 500 errors.
//
// Run under local-only.sb:
//   KF_NODE_RUNNER_DIST=/path/to/kineticflux-runner-node/dist \
//     sandbox-exec -f crates/kf-proof/tools/local-only.sb \
//     node crates/kf-proof/tools/record-g14-throttle-400.mjs
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { nodeRunnerDist } from './node-runner.mjs';

const repo = process.argv[2] || path.join(import.meta.dirname, '../../..');
const distDir = nodeRunnerDist;

const RC = path.join(repo, 'crates/kf-proof/tools/record-connectors');
const imp = (f) => import(pathToFileURL(path.join(RC, f)).href);
const { installHooks, closeHooks } = await imp('hooks.mjs');
const { loadRunner, runRecordedCase } = await imp('engine-runner.mjs');
const { binAns, emptyAns, jsonAns, textAns } = await imp('suite-helpers.mjs');

const AWS_HDR = [['x-amzn-requestid', 'req-1']];
const KINESIS_HDR = [['content-type', 'application/x-amz-json-1.1'], ...AWS_HDR];
const SNS_PUB_XML = '<PublishResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><PublishResult><MessageId>94f20ce6-13c5-43a0-9a9e-ca52d816e90b</MessageId></PublishResult><ResponseMetadata><RequestId>f187a3c1</RequestId></ResponseMetadata></PublishResponse>';
const md5Of = (s) => createHash('md5').update(s).digest('hex');

const awsConn = {
  authType: 'AWS_ACCESS_KEY',
  creds: {
    accessKeyId: 'AKIDEXAMPLE',
    secretAccessKey: 'invented_aws_secret_key_0000000000000001',
    region: 'us-east-1',
  },
};
const snsConn = {
  authType: 'AWS_SNS',
  creds: {
    accessKeyId: 'AKIDEXAMPLE',
    secretAccessKey: 'invented_aws_secret_key_0000000000000001',
    region: 'us-east-1',
  },
};
const s3Conn = {
  authType: 'S3_ACCESS_KEY',
  creds: {
    accessKeyId: 'AKIDEXAMPLE',
    secretAccessKey: 'invented_aws_secret_key_0000000000000001',
    region: 'us-east-1',
    bucket: 'kf-bucket',
  },
};
const sqsConn = {
  authType: 'AWS_ACCESS_KEY',
  creds: {
    accessKeyId: 'AKIDEXAMPLE',
    secretAccessKey: 'invented_aws_secret_key_0000000000000001',
    region: 'us-east-1',
    queueUrl: 'https://sqs.us-east-1.amazonaws.com/123456789012/kf-queue',
  },
};

const jsonErr400 = (type, message, extraHdr = AWS_HDR) =>
  jsonAns(400, { __type: type, message }, extraHdr);
const xmlErr400 = (code, message) =>
  textAns(400, `<?xml version="1.0" encoding="UTF-8"?><ErrorResponse><Error><Code>${code}</Code><Message>${message}</Message></Error><RequestId>req-1</RequestId></ErrorResponse>`, 'text/xml', AWS_HDR);
const s3XmlErr400 = (code, message) =>
  textAns(400, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${code}</Code><Message>${message}</Message><RequestId>req-1</RequestId></Error>`, 'application/xml', AWS_HDR);

const CASES = [
  {
    component: 'aws-dynamodb.aws_dynamodb_get_item',
    name: 'ddb_400_throttle_then_ok',
    inputs: { tableName: 'tbl', key: '{"id":"1"}' },
    connection: awsConn,
    answers: [
      jsonErr400('com.amazonaws.dynamodb.v20120810#ProvisionedThroughputExceededException', 'Rate exceeded'),
      jsonErr400('com.amazonaws.dynamodb.v20120810#ProvisionedThroughputExceededException', 'Rate exceeded'),
      jsonAns(200, { Item: { id: { S: '1' } } }, AWS_HDR),
    ],
  },
  {
    component: 'aws-dynamodb.aws_dynamodb_get_item',
    name: 'ddb_400_throttle_exhausted',
    inputs: { tableName: 'tbl', key: '{"id":"1"}' },
    connection: awsConn,
    answers: Array.from({ length: 12 }, () =>
      jsonErr400('com.amazonaws.dynamodb.v20120810#ProvisionedThroughputExceededException', 'Rate exceeded'),
    ),
  },
  {
    component: 'aws-kinesis.aws_kinesis_put_record',
    name: 'kinesis_put_400_throttle_then_ok',
    transport: 'http2',
    inputs: { streamName: 'orders', partitionKey: 'pk-1', data: '{"ok":true}' },
    connection: awsConn,
    answers: [
      jsonErr400('ProvisionedThroughputExceededException', 'Rate exceeded for shard', KINESIS_HDR),
      jsonErr400('ProvisionedThroughputExceededException', 'Rate exceeded for shard', KINESIS_HDR),
      jsonAns(200, { ShardId: 'shardId-000000000000', SequenceNumber: '12345' }, KINESIS_HDR),
    ],
  },
  {
    component: 'aws-kinesis.aws_kinesis_put_record',
    name: 'kinesis_put_400_validation_single_req',
    transport: 'http2',
    inputs: { streamName: 'orders', partitionKey: 'pk-1', data: '{"ok":true}' },
    connection: awsConn,
    answers: [
      jsonErr400('ValidationException', 'Invalid input', KINESIS_HDR),
    ],
  },
  {
    component: 'aws-kinesis.aws_kinesis_put_record',
    name: 'kinesis_put_500_single_req',
    transport: 'http2',
    inputs: { streamName: 'orders', partitionKey: 'pk-1', data: '{"ok":true}' },
    connection: awsConn,
    answers: [
      jsonAns(500, { __type: 'InternalFailure', message: 'Boom' }, KINESIS_HDR),
      jsonAns(200, { ShardId: 'shardId-000000000000', SequenceNumber: '12345' }, KINESIS_HDR),
    ],
  },
  {
    component: 'aws-lambda.aws_lambda_invoke',
    name: 'lambda_invoke_400_header_throttle_then_ok',
    inputs: { functionName: 'my-fn' },
    connection: awsConn,
    answers: [
      jsonAns(400, { message: 'Rate exceeded' }, [['x-amzn-errortype', 'TooManyRequestsException:'], ...AWS_HDR]),
      jsonAns(400, { message: 'Rate exceeded' }, [['x-amzn-errortype', 'TooManyRequestsException:'], ...AWS_HDR]),
      jsonAns(200, { a: 1 }, AWS_HDR),
    ],
  },
  {
    component: 'sqs.sqs-send-message',
    name: 'sqs_send_400_throttle_then_ok',
    inputs: { messageBody: 'hello' },
    connection: sqsConn,
    answers: [
      jsonErr400('ThrottlingException', 'Request was throttled'),
      jsonErr400('ThrottlingException', 'Request was throttled'),
      jsonAns(200, { MessageId: 'msg-1', MD5OfMessageBody: md5Of('hello') }, AWS_HDR),
    ],
  },
  {
    component: 'aws-sns.aws_sns_publish',
    name: 'sns_publish_400_xml_throttle_then_ok',
    inputs: { topicArn: 'arn:aws:sns:us-east-1:123456789012:alerts', message: 'Hello' },
    connection: snsConn,
    answers: [
      xmlErr400('Throttling', 'Rate exceeded'),
      xmlErr400('Throttling', 'Rate exceeded'),
      textAns(200, SNS_PUB_XML, 'text/xml', AWS_HDR),
    ],
  },
  {
    component: 's3.s3_download',
    name: 's3_download_400_xml_slowdown_then_ok',
    inputs: { key: 'a.txt' },
    connection: s3Conn,
    answers: [
      emptyAns(200, [['content-length', '3'], ['content-type', 'text/plain'], ['etag', '"6805f2cfc46c0f04559748bb039d69ae"'], ...AWS_HDR]),
      s3XmlErr400('SlowDown', 'Reduce your request rate'),
      s3XmlErr400('SlowDown', 'Reduce your request rate'),
      binAns(200, Buffer.from('hi!'), 'text/plain', [['etag', '"6805f2cfc46c0f04559748bb039d69ae"'], ...AWS_HDR]),
    ],
  },
  {
    component: 'aws-comprehend.aws_comprehend_detect_sentiment',
    name: 'comprehend_400_throttle_then_ok',
    inputs: { text: 'Great product', languageCode: 'en' },
    connection: awsConn,
    answers: [
      jsonErr400('ThrottlingException', 'Rate exceeded'),
      jsonErr400('ThrottlingException', 'Rate exceeded'),
      jsonAns(200, { Sentiment: 'POSITIVE', SentimentScore: { Positive: 0.99, Negative: 0.0, Neutral: 0.01, Mixed: 0.0 } }, AWS_HDR),
    ],
  },
  {
    component: 'aws-redshift.aws-redshift-execute-statement',
    name: 'redshift_400_throttle_then_ok',
    inputs: { database: 'dev', sql: 'SELECT 1', workgroupName: 'w' },
    connection: awsConn,
    answers: [
      jsonErr400('ThrottlingException', 'Rate exceeded'),
      jsonErr400('ThrottlingException', 'Rate exceeded'),
      jsonAns(200, { Id: 'd9b6c0c9-0747-4bf4-b142-e8883122f766', CreatedAt: 1598323175.823, Status: 'FINISHED', HasResultSet: false }, AWS_HDR),
    ],
  },
];

await installHooks(distDir);
const runner = await loadRunner(distDir);
const outCases = [];
for (const spec of CASES) {
  const Step = runner.byId.get(spec.component);
  if (!Step) throw new Error(`Missing component: ${spec.component}`);
  const inputsObj = { connectorInstanceId: '11111111-1111-4111-8111-111111111111', ...spec.inputs };
  const rec = await runRecordedCase(
    Step,
    spec.component,
    {
      name: spec.name,
      kind: 'aws_400_throttle',
      inputs: JSON.stringify(inputsObj),
      connection: spec.connection,
      preparedAnswers: spec.answers,
    },
    runner,
    { transport: spec.transport },
  );
  outCases.push({
    component: spec.component,
    version: runner.versions?.get?.(spec.component) ?? 1,
    ...rec,
    preparedAnswers: spec.answers,
  });
  console.log(spec.name, 'reqs=', rec.requests.length, 'status=', rec.outcome.status, rec.outcome.error?.code ?? '');
}

const outPath = path.join(repo, 'crates/kf-proof/recordings/g14-throttle-400.json');
fs.writeFileSync(outPath, JSON.stringify({ cases: outCases }, null, 2) + '\n');
console.log(`Wrote ${outPath} (${outCases.length} cases)`);
await closeHooks();
process.exit(0);
