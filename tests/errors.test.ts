import { describe, expect, test } from 'vitest';
import { mapServerErrors } from '../public/lib/errors.js';

const KNOWN = ['iss', 'exp', 'crit'];

describe('mapServerErrors', () => {
  test('keeps errors for fields the form shows', () => {
    expect(mapServerErrors([{ field: 'exp', message: 'bad exp' }], KNOWN)).toEqual({ exp: 'bad exp' });
  });

  test('keeps the custom-claims key', () => {
    expect(mapServerErrors([{ field: 'custom', message: 'dup' }], KNOWN)).toEqual({ custom: 'dup' });
  });

  test('moves errors for fields the form does not show (e.g. "header") to the visible _other slot', () => {
    expect(mapServerErrors([{ field: 'header', message: 'Extension "foo" is not recognized' }], KNOWN)).toEqual({
      _other: 'Extension "foo" is not recognized',
    });
  });

  test('joins several messages for one field', () => {
    expect(mapServerErrors([{ field: 'custom', message: 'a' }, { field: 'custom', message: 'b' }], KNOWN)).toEqual({
      custom: 'a; b',
    });
  });

  test('treats an empty field name as _other', () => {
    expect(mapServerErrors([{ field: '', message: 'Request must be a JSON object' }], KNOWN)).toEqual({
      _other: 'Request must be a JSON object',
    });
  });
});
