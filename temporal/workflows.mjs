import { proxyActivities } from '@temporalio/workflow';

const { ingestDShield, ingestUsgs, ingestBreaches } = proxyActivities({
  startToCloseTimeout: '2 minutes',
  retry: {
    initialInterval: '1 second',
    backoffCoefficient: 2,
    maximumAttempts: 5,
  },
});

export async function ingestAllWorkflow() {
  const results = [];
  results.push(await ingestDShield());
  results.push(await ingestUsgs());
  results.push(await ingestBreaches());
  return results;
}
