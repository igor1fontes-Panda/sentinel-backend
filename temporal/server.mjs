import { TestWorkflowEnvironment } from '@temporalio/testing';

const env = await TestWorkflowEnvironment.createLocal({
  server: {
    port: 7233,
    ui: true,
    executable: { type: 'cached-download', version: 'v1.10.1' },
    startupTimeout: '1 minute',
  },
});

console.log('Temporal Web UI: http://localhost:8233');

async function shutdown() {
  await env.teardown();
  process.exit();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

setInterval(() => {}, 60000);
