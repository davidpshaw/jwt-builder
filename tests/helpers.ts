import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

export const ENTRYPOINT = resolve(import.meta.dirname, '../docker/entrypoint.sh');

/**
 * Creates a fresh temporary directory.
 * @param prefix - directory name prefix
 * @returns the absolute path
 */
export function tempDir(prefix = 'jwtw-'): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

/**
 * Runs docker/entrypoint.sh against a key directory, capturing status and output.
 * @param keyDir - directory used as KEY_DIR
 */
export function runEntrypoint(keyDir: string) {
  return spawnSync('sh', [ENTRYPOINT, 'true'], {
    env: { ...process.env, KEY_DIR: keyDir },
    encoding: 'utf8',
  });
}

/**
 * Creates a temp dir holding a freshly generated key pair via the real entrypoint.
 * @returns the directory path
 */
export function makeKeyDir(): string {
  const dir = tempDir();
  execFileSync('sh', [ENTRYPOINT, 'true'], { env: { ...process.env, KEY_DIR: dir } });
  return dir;
}
