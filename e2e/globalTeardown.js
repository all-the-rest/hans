//! Stop the server started by globalSetup and remove its temporary database.

import { existsSync, readFileSync, rmSync, unlinkSync } from 'node:fs';

export default async function globalTeardown() {
  const statePath = '.tmp/server.json';
  if (!existsSync(statePath)) return;
  const { pid, dir } = JSON.parse(readFileSync(statePath, 'utf8'));
  try {
    process.kill(pid, 'SIGTERM');
  } catch {
    // Already gone.
  }
  rmSync(dir, { recursive: true, force: true });
  unlinkSync(statePath);
}
