import process from 'node:process';
import { runInactivityPurgeWorker } from '../dist/purge-worker.js';

await runInactivityPurgeWorker(process.env);
