// The ingestion steps are the existing exported functions in
// src/services/ingestion.ts. Each one calls safeFetch and the PostgreSQL pool,
// so each runs as a Temporal activity.
export { ingestDShield, ingestUsgs, ingestBreaches } from '../src/services/ingestion.ts';
