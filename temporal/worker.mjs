import { fileURLToPath } from 'node:url';
import { NativeConnection, Worker } from '@temporalio/worker';
import { loadClientConnectConfig } from '@temporalio/envconfig';
import * as activities from './activities.mjs';

const taskQueue = 'sentinel-ingestion';
const workflowsPath = fileURLToPath(new URL('./workflows.mjs', import.meta.url));

const { connectionOptions, namespace } = loadClientConnectConfig();

const worker = await Worker.create({
  connection: await NativeConnection.connect(connectionOptions),
  namespace,
  taskQueue,
  workflowsPath,
  activities,
});

await worker.run();
