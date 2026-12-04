import { describe, expect, test } from 'vitest';
import { loadConfig } from '../src/config.js';

describe('loadConfig', () => {
  test('applies defaults', () => {
    expect(loadConfig({})).toEqual({ port: 3000, keyDir: '/data/keys', authSecret: undefined });
  });

  test('reads PORT, KEY_DIR and AUTH_SECRET', () => {
    expect(loadConfig({ PORT: '8080', KEY_DIR: '/k', AUTH_SECRET: 's' })).toEqual({
      port: 8080,
      keyDir: '/k',
      authSecret: 's',
    });
  });

  test('treats empty AUTH_SECRET as unset', () => {
    expect(loadConfig({ AUTH_SECRET: '' }).authSecret).toBeUndefined();
  });

  test('rejects a non-numeric PORT', () => {
    expect(() => loadConfig({ PORT: 'abc' })).toThrow();
  });
});
