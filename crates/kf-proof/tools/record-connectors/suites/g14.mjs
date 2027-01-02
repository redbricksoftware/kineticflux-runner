/**
 * Group G14 recording suite (A4): 8 AWS vendors, 26 actions.
 *   aws-comprehend (4), aws-dynamodb (4), aws-kinesis (3, HTTP/2 via Smithy handler hook),
 *   aws-lambda (2), aws-redshift (4), aws-sns (3), s3 (5), sqs (1: sqs-send-message; trigger is R5).
 */
import { createHash } from 'node:crypto';
import { SPECIAL_TEXT } from '../coverage.mjs';
import { binAns, emptyAns, jsonAns, makeActionCases, textAns, withAutoCoverage } from '../suite-helpers.mjs';

const SAMPLE_FILE = {
  handleType: 'file',
  bytes: Buffer.from('hi!', 'utf8').toString('base64'),
  filename: 'hello.txt',
  mimeType: 'text/plain',
  sizeBytes: 3,
};

const AWS_HDR = [['x-amzn-requestid', 'req-1']];
const KINESIS_HDR = [['content-type', 'application/x-amz-json-1.1'], ...AWS_HDR];
const SNS_PUB_XML = '<PublishResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><PublishResult><MessageId>94f20ce6-13c5-43a0-9a9e-ca52d816e90b</MessageId></PublishResult><ResponseMetadata><RequestId>f187a3c1</RequestId></ResponseMetadata></PublishResponse>';
const SNS_TOPICS_XML = '<ListTopicsResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><ListTopicsResult><Topics><member><TopicArn>arn:aws:sns:us-east-1:123456789012:alerts</TopicArn></member></Topics></ListTopicsResult><ResponseMetadata><RequestId>f187a3c1</RequestId></ResponseMetadata></ListTopicsResponse>';
const SNS_SUBS_XML = '<ListSubscriptionsResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/"><ListSubscriptionsResult><Subscriptions><member><SubscriptionArn>arn:aws:sns:us-east-1:123456789012:alerts:sub1</SubscriptionArn><TopicArn>arn:aws:sns:us-east-1:123456789012:alerts</TopicArn><Protocol>email</Protocol><Endpoint>a@example.com</Endpoint></member></Subscriptions></ListSubscriptionsResult><ResponseMetadata><RequestId>f187a3c1</RequestId></ResponseMetadata></ListSubscriptionsResponse>';
const S3_LIST_XML = '<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>kf-bucket</Name><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated><Contents><Key>a.txt</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>&quot;6805f2cfc46c0f04559748bb039d69ae&quot;</ETag><Size>3</Size></Contents></ListBucketResult>';

const G14_COVERAGE_OVERRIDES = {
  'aws-comprehend.aws_comprehend_detect_entities': { values: { text: 'Ada works at Acme', languageCode: 'fr' } },
  'aws-comprehend.aws_comprehend_detect_key_phrases': { values: { text: 'Ada works at Acme', languageCode: 'fr' } },
  'aws-comprehend.aws_comprehend_detect_sentiment': { values: { text: 'Great product', languageCode: 'fr' } },
  'aws-dynamodb.aws_dynamodb_get_item': { values: { tableName: 'tbl', key: '{"id":"1"}' } },
  'aws-dynamodb.aws_dynamodb_put_item': { values: { tableName: 'tbl', item: '{"id":"1"}' } },
  'aws-dynamodb.aws_dynamodb_query': { values: { tableName: 'tbl', keyConditionExpression: '#id = :a', expressionAttributeValues: '{":a":"1"}', expressionAttributeNames: '{"#id":"id"}', cursor: '{"id":{"S":"1"}}' } },
  'aws-dynamodb.aws_dynamodb_scan': { values: { tableName: 'tbl', expressionAttributeValues: '{":a":"1"}', expressionAttributeNames: '{"#id":"id"}', cursor: '{"id":{"S":"1"}}' } },
  'aws-redshift.aws-redshift-execute-statement': { values: { database: 'dev', sql: 'SELECT 1', workgroupName: 'w', parameters: '{"a":"1"}' } },
  'aws-redshift.aws-redshift-list-databases': { values: { database: 'dev', workgroupName: 'w' } },
  's3.s3_delete': { specialTextField: 'key' },
  's3.s3_download': { specialTextField: 'key' },
  's3.s3_list': { specialTextField: 'prefix' },
  's3.s3_signed_url': { specialTextField: 'key', skipVendorErrors: true, skipUnreadable: true },
  's3.s3_upload': { values: { file: SAMPLE_FILE, key: 'a.txt' } },
};

export function buildSuite(runner) {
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

  const md5Of = (s) => createHash('md5').update(s).digest('hex');

  const raw = [
    // --- aws-comprehend (4) ---
    makeActionCases({
      component: 'aws-comprehend.aws_comprehend_detect_entities',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_detect',
        inputs: { text: 'Ada works at Acme', languageCode: 'en' },
        answers: [jsonAns(200, { Entities: [{ Text: 'Ada', Type: 'PERSON', Score: 0.99, BeginOffset: 0, EndOffset: 3 }] }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-comprehend.aws_comprehend_detect_key_phrases',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_detect',
        inputs: { text: 'Ada works at Acme', languageCode: 'en' },
        answers: [jsonAns(200, { KeyPhrases: [{ Text: 'Acme', Score: 0.98, BeginOffset: 13, EndOffset: 17 }] }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-comprehend.aws_comprehend_detect_language',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_detect',
        inputs: { text: 'Hello world' },
        answers: [jsonAns(200, { Languages: [{ LanguageCode: 'en', Score: 0.99 }] }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-comprehend.aws_comprehend_detect_sentiment',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_detect',
        inputs: { text: 'Great product', languageCode: 'en' },
        answers: [jsonAns(200, { Sentiment: 'POSITIVE', SentimentScore: { Positive: 0.99, Negative: 0.0, Neutral: 0.01, Mixed: 0.0 } }, AWS_HDR)],
      }],
    }),

    // --- aws-dynamodb (4) ---
    makeActionCases({
      component: 'aws-dynamodb.aws_dynamodb_get_item',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_get',
        inputs: { tableName: 'tbl', key: '{"id":"1"}' },
        answers: [jsonAns(200, { Item: { id: { S: '1' } } }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-dynamodb.aws_dynamodb_put_item',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_put',
        inputs: { tableName: 'tbl', item: '{"id":"1"}' },
        answers: [jsonAns(200, {}, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-dynamodb.aws_dynamodb_query',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_query',
        inputs: { tableName: 'tbl', keyConditionExpression: 'id = :a', expressionAttributeValues: '{":a":"1"}' },
        answers: [jsonAns(200, { Items: [{ id: { S: '1' } }], Count: 1, ScannedCount: 1 }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-dynamodb.aws_dynamodb_scan',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_scan',
        inputs: { tableName: 'tbl' },
        answers: [jsonAns(200, { Items: [{ id: { S: '1' } }], Count: 1, ScannedCount: 1 }, AWS_HDR)],
      }],
    }),

    // --- aws-kinesis (3, real transport: HTTP/2) ---
    {
      ...makeActionCases({
        component: 'aws-kinesis.aws_kinesis_describe_stream',
        connection: awsConn,
        ordinary: [{
          name: 'ordinary_describe',
          inputs: { streamName: 'orders' },
          answers: [jsonAns(200, {
            StreamDescription: {
              StreamName: 'orders',
              StreamARN: 'arn:aws:kinesis:us-east-1:123456789012:stream/orders',
              StreamStatus: 'ACTIVE',
              RetentionPeriodHours: 24,
              HasMoreShards: false,
              Shards: [{ ShardId: 'shardId-000000000000', SequenceNumberRange: { StartingSequenceNumber: '1' } }],
            },
          }, KINESIS_HDR)],
        }],
      }),
      transport: 'http2',
    },
    {
      ...makeActionCases({
        component: 'aws-kinesis.aws_kinesis_list_streams',
        connection: awsConn,
        ordinary: [{
          name: 'ordinary_list',
          inputs: {},
          answers: [jsonAns(200, { StreamNames: ['orders'], HasMoreStreams: false }, KINESIS_HDR)],
        }],
      }),
      transport: 'http2',
    },
    {
      ...makeActionCases({
        component: 'aws-kinesis.aws_kinesis_put_record',
        connection: awsConn,
        ordinary: [{
          name: 'ordinary_put',
          inputs: { streamName: 'orders', partitionKey: 'pk-1', data: '{"ok":true}' },
          answers: [jsonAns(200, { ShardId: 'shardId-000000000000', SequenceNumber: '49590338271490256608559692538361571095921575989136588898' }, KINESIS_HDR)],
        }],
      }),
      transport: 'http2',
    },

    // --- aws-lambda (2) ---
    makeActionCases({
      component: 'aws-lambda.aws_lambda_invoke',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_invoke',
        inputs: { functionName: 'my-fn' },
        answers: [jsonAns(200, { a: 1 }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-lambda.aws_lambda_list_functions',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [jsonAns(200, { Functions: [{ FunctionName: 'my-fn', Runtime: 'nodejs22.x' }] }, AWS_HDR)],
      }],
    }),

    // --- aws-redshift (4) ---
    makeActionCases({
      component: 'aws-redshift.aws-redshift-describe-statement',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_describe',
        inputs: { statementId: 'd9b6c0c9-0747-4bf4-b142-e8883122f766' },
        answers: [jsonAns(200, { Id: 'd9b6c0c9-0747-4bf4-b142-e8883122f766', Status: 'FINISHED', HasResultSet: false }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-redshift.aws-redshift-execute-statement',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_execute',
        inputs: { database: 'dev', sql: 'SELECT 1', workgroupName: 'w' },
        answers: [jsonAns(200, { Id: 'd9b6c0c9-0747-4bf4-b142-e8883122f766', CreatedAt: 1598323175.823, Status: 'FINISHED', HasResultSet: false }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-redshift.aws-redshift-get-statement-result',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_result',
        inputs: { statementId: 'd9b6c0c9-0747-4bf4-b142-e8883122f766' },
        answers: [jsonAns(200, { ColumnMetadata: [{ name: 'n', typeName: 'int4' }], Records: [[{ longValue: 1 }]], TotalNumRows: 1 }, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-redshift.aws-redshift-list-databases',
      connection: awsConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: { database: 'dev', workgroupName: 'w' },
        answers: [jsonAns(200, { Databases: ['dev'] }, AWS_HDR)],
      }],
    }),

    // --- aws-sns (3) ---
    makeActionCases({
      component: 'aws-sns.aws_sns_list_subscriptions',
      connection: snsConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [textAns(200, SNS_SUBS_XML, 'text/xml', AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-sns.aws_sns_list_topics',
      connection: snsConn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [textAns(200, SNS_TOPICS_XML, 'text/xml', AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 'aws-sns.aws_sns_publish',
      connection: snsConn,
      ordinary: [{
        name: 'ordinary_publish',
        inputs: { topicArn: 'arn:aws:sns:us-east-1:123456789012:alerts', message: 'Hello' },
        answers: [textAns(200, SNS_PUB_XML, 'text/xml', AWS_HDR)],
      }],
    }),

    // --- s3 (5) ---
    makeActionCases({
      component: 's3.s3_delete',
      connection: s3Conn,
      ordinary: [{
        name: 'ordinary_delete',
        inputs: { key: 'a.txt' },
        answers: [emptyAns(204, AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 's3.s3_download',
      connection: s3Conn,
      preAnswers: [emptyAns(200, [['content-length', '3'], ['content-type', 'text/plain'], ['etag', '"6805f2cfc46c0f04559748bb039d69ae"'], ...AWS_HDR])],
      ordinary: [{
        name: 'ordinary_download',
        inputs: { key: 'a.txt' },
        answers: [
          emptyAns(200, [['content-length', '3'], ['content-type', 'text/plain'], ['etag', '"6805f2cfc46c0f04559748bb039d69ae"'], ...AWS_HDR]),
          binAns(200, Buffer.from('hi!'), 'text/plain', [['etag', '"6805f2cfc46c0f04559748bb039d69ae"'], ...AWS_HDR]),
        ],
      }],
    }),
    makeActionCases({
      component: 's3.s3_list',
      connection: s3Conn,
      ordinary: [{
        name: 'ordinary_list',
        inputs: {},
        answers: [textAns(200, S3_LIST_XML, 'application/xml', AWS_HDR)],
      }],
    }),
    makeActionCases({
      component: 's3.s3_signed_url',
      connection: s3Conn,
      ordinary: [{
        name: 'ordinary_sign_get',
        inputs: { key: 'a.txt', operation: 'get' },
        answers: [],
      }],
    }),
    makeActionCases({
      component: 's3.s3_upload',
      connection: s3Conn,
      ordinary: [{
        name: 'ordinary_upload',
        inputs: { file: SAMPLE_FILE, key: 'a.txt' },
        answers: [emptyAns(200, [['etag', '"6805f2cfc46c0f04559748bb039d69ae"'], ...AWS_HDR])],
      }],
    }),

    // --- sqs (1 action) ---
    makeActionCases({
      component: 'sqs.sqs-send-message',
      connection: sqsConn,
      ordinary: [{
        name: 'ordinary_send',
        inputs: { messageBody: 'hello sqs' },
        answers: [jsonAns(200, { MessageId: 'm1', MD5OfMessageBody: md5Of('hello sqs') }, AWS_HDR)],
      }],
    }),
  ];

  return raw.map((spec) => {
    const res = withAutoCoverage(spec, runner, G14_COVERAGE_OVERRIDES[spec.component]);
    if (spec.component === 'aws-lambda.aws_lambda_invoke') {
      for (const c of res.cases) {
        if (c.name === 'ordinary_enum_invocationType_Event' || c.name === 'ordinary_all_optionals') {
          c.preparedAnswers = [emptyAns(202, AWS_HDR)];
        } else if (c.name === 'ordinary_enum_invocationType_DryRun') {
          c.preparedAnswers = [emptyAns(204, AWS_HDR)];
        }
      }
    }
    if (spec.component === 'sqs.sqs-send-message') {
      const sp = res.cases.find((c) => c.name === 'ordinary_special_text');
      if (sp) {
        sp.preparedAnswers = [jsonAns(200, { MessageId: 'm1', MD5OfMessageBody: md5Of(SPECIAL_TEXT) }, AWS_HDR)];
      }
    }
    if (spec.component === 's3.s3_download') {
      // Vendor error cases fail on the first HEAD request; unreadable cases pass HEAD and get the unreadable body on GET.
      for (const c of res.cases) {
        if (c.kind === 'vendor error') {
          c.preparedAnswers = c.preparedAnswers.slice(1);
        }
      }
    }
    // @aws-sdk/* clients default to maxAttempts=3 (DynamoDB defaults to 10; retryOnlyWhenThrottled retries 429 on writes, 429+500 on reads/idempotent).
    const Step = runner.byId.get(spec.component);
    const isUnsafe = Step?.repeatSafety === 'unsafe';
    const maxAttempts = spec.component.startsWith('aws-dynamodb.') ? 10 : 3;
    for (const c of res.cases) {
      if (c.name === 'vendor_err_429_numeric' || c.name === 'vendor_err_429_date') {
        const one = c.preparedAnswers[0];
        c.preparedAnswers = Array(maxAttempts).fill(one);
      } else if (c.name === 'vendor_err_500' && !isUnsafe) {
        const one = c.preparedAnswers[0];
        c.preparedAnswers = Array(maxAttempts).fill(one);
      }
    }
    if (spec.transport) res.transport = spec.transport;
    return res;
  });
}
