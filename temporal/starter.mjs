import { Client, Connection } from '@temporalio/client';
import { loadClientConnectConfig } from '@temporalio/envconfig';

const taskQueue = 'sentinel-ingestion';

const { connectionOptions, namespace } = loadClientConnectConfig();
const client = new Client({
  connection: await Connection.connect(connectionOptions),
  namespace,
});

const result = await client.workflow.execute('ingestAllWorkflow', {
  taskQueue,
  workflowId: `ingest-all-${Date.now()}`,
  args: [],
});

console.log(JSON.stringify(result, null, 2));
