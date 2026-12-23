import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { TestWorkflowEnvironment } from '@temporalio/testing';
import { Worker } from '@temporalio/worker';

const taskQueue = 'sentinel-ingestion-test';
const workflowsPath = fileURLToPath(new URL('./workflows.mjs', import.meta.url));

test('ingestAllWorkflow completes after retrying one failed step', async () => {
  const env = await TestWorkflowEnvironment.createLocal({
    server: {
      executable: { type: 'cached-download', version: 'v1.10.1' },
      startupTimeout: '1 minute',
    },
  });

  let dshieldCalls = 0;
  let usgsCalls = 0;
  let breachesCalls = 0;

  const activities = {
    async ingestDShield() {
      dshieldCalls += 1;
      if (dshieldCalls === 1) {
        throw new Error('simulated DShield fetch timeout');
      }
      return { feed: 'dshield', inserted: 1, skipped: 0 };
    },
    async ingestUsgs() {
      usgsCalls += 1;
      return { feed: 'usgs', inserted: 2, skipped: 0 };
    },
    async ingestBreaches() {
      breachesCalls += 1;
      return { feed: 'breaches', inserted: 3, skipped: 0 };
    },
  };

  try {
    const worker = await Worker.create({
      connection: env.nativeConnection,
      taskQueue,
      workflowsPath,
      activities,
    });

    const result = await worker.runUntil(
      env.client.workflow.execute('ingestAllWorkflow', {
        taskQueue,
        workflowId: 'ingest-all-test',
        args: [],
      }),
    );

    assert.equal(result.length, 3);
    assert.deepEqual(
      result.map((r) => r.feed),
      ['dshield', 'usgs', 'breaches'],
    );
    assert.equal(dshieldCalls, 2, 'ingestDShield ran twice: one failure, then one success');
    assert.equal(usgsCalls, 1);
    assert.equal(breachesCalls, 1);
  } finally {
    await env.teardown();
  }
});
