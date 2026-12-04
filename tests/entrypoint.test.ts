import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { runEntrypoint, tempDir } from './helpers.js';

describe('docker/entrypoint.sh', () => {
  test('generates a key pair valid for more than 90 years in an empty dir', () => {
    const dir = tempDir();
    const res = runEntrypoint(dir);
    expect(res.status).toBe(0);
    expect(existsSync(join(dir, 'jwt-signing.key'))).toBe(true);
    expect(existsSync(join(dir, 'jwt-signing.crt'))).toBe(true);
    expect(statSync(join(dir, 'jwt-signing.key')).mode & 0o777).toBe(0o600);
    const check = spawnSync(
      'openssl',
      ['x509', '-in', join(dir, 'jwt-signing.crt'), '-noout', '-checkend', String(90 * 365 * 86400)],
      { encoding: 'utf8' },
    );
    expect(check.status).toBe(0); // 0 = will not expire within 90 years
  });

  test('leaves an existing pair untouched on a second run', () => {
    const dir = tempDir();
    runEntrypoint(dir);
    const before = readFileSync(join(dir, 'jwt-signing.key'));
    expect(runEntrypoint(dir).status).toBe(0);
    expect(readFileSync(join(dir, 'jwt-signing.key')).equals(before)).toBe(true);
  });

  test('refuses to start when only the key exists', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'jwt-signing.key'), 'not a real key');
    const res = runEntrypoint(dir);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toContain('incomplete key pair');
    expect(existsSync(join(dir, 'jwt-signing.crt'))).toBe(false);
  });
});
