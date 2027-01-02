// The signed addresses of the AWS SDK that the real Node runner uses. Cases on stdin: [[region, endpoint, forcePathStyle, bucket, key, operation]]
import path from 'node:path';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const require = createRequire(path.join(process.env.KF_NODE_RUNNER_DIST, '../package.json'));
const { S3Client, GetObjectCommand, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const results = [];
for (const [region, endpoint, forcePathStyle, Bucket, Key, operation] of JSON.parse(readFileSync(0, 'utf8'))) {
  const client = new S3Client({
    region,
    credentials: { accessKeyId: 'AKIAINVENTED', secretAccessKey: 'invented-secret-key' },
    ...(endpoint ? { endpoint, forcePathStyle } : {}),
  });
  const command = operation === 'put' ? new PutObjectCommand({ Bucket, Key }) : new GetObjectCommand({ Bucket, Key });
  results.push(await getSignedUrl(client, command, { expiresIn: 900, signingDate: new Date('2027-01-01T10:20:30Z') }));
}
process.stdout.write(JSON.stringify(results), () => process.exit(0));
