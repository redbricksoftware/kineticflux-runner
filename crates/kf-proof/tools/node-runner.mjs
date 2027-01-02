// Where the built files of the Node runner are. Cargo sets the variable for the tests.
import { existsSync } from 'node:fs';

export const nodeRunnerDist = process.env.KF_NODE_RUNNER_DIST;

if (!nodeRunnerDist || !existsSync(nodeRunnerDist)) {
  throw new Error(
    `The Node runner was not found at ${nodeRunnerDist ?? '(KF_NODE_RUNNER_DIST is not set)'}. ` +
      'Clone kineticflux-runner-node, run npm ci in it, and set KF_NODE_RUNNER_DIST to its dist folder.',
  );
}
