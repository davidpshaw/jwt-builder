import { describe, expect, test } from 'vitest';
import { FIELDS } from '../src/fields.js';
import { validateSignRequest } from '../src/validate.js';

const NOW = 1_800_000_000;
/** Validates a request at the fixed test time. */
const v = (req: unknown) => validateSignRequest(req, NOW);
/** Names of the fields that failed validation. */
const errorFields = (req: unknown) => v(req).errors.map((e) => e.field);

describe('validateSignRequest', () => {
  test('accepts a minimal request and returns the payload', () => {
    const r = v({ claims: { iss: 'https://a.example' } });
    expect(r.errors).toEqual([]);
    expect(r.claims).toEqual({ iss: 'https://a.example' });
  });

  test('accepts an issuer that is not a URI', () => {
    expect(v({ claims: { iss: 'not a uri' } }).errors).toEqual([]);
  });

  test.each([1.5, -1, '123', Number.NaN])('rejects exp = %s', (exp) => {
    expect(errorFields({ claims: { exp } })).toContain('exp');
  });

  test('rejects nbf and iat of the wrong type too', () => {
    expect(errorFields({ claims: { nbf: 'x', iat: 1.2 } })).toEqual(expect.arrayContaining(['nbf', 'iat']));
  });

  test.each([[[]], [['']], [['a', '']], [''], [5]])('rejects aud = %j', (aud) => {
    expect(errorFields({ claims: { aud } })).toContain('aud');
  });

  test('accepts aud as a string or a list of strings', () => {
    expect(v({ claims: { aud: 'api' } }).errors).toEqual([]);
    expect(v({ claims: { aud: ['a', 'b'] } }).claims.aud).toEqual(['a', 'b']);
  });

  test('rejects non-URL jku and x5u', () => {
    expect(errorFields({ header: { jku: 'nope', x5u: 'also nope' } })).toEqual(
      expect.arrayContaining(['jku', 'x5u']),
    );
    expect(v({ header: { jku: 'https://x.example/jwks.json' } }).errors).toEqual([]);
  });

  test('rejects custom keys that are registered names or duplicated', () => {
    expect(errorFields({ custom: [{ key: 'iss', type: 'string', value: 'x' }] })).toContain('custom');
    expect(
      errorFields({
        custom: [
          { key: 'role', type: 'string', value: 'a' },
          { key: 'role', type: 'string', value: 'b' },
        ],
      }),
    ).toContain('custom');
  });

  test('rejects a number custom claim whose value is not a number', () => {
    expect(errorFields({ custom: [{ key: 'n', type: 'number', value: 'abc' }] })).toContain('custom');
  });

  test('converts custom rows to typed values', () => {
    const r = v({
      custom: [
        { key: 's', type: 'string', value: '42' },
        { key: 'n', type: 'number', value: '42' },
        { key: 'b', type: 'boolean', value: 'true' },
        { key: 'j', type: 'json', value: '{"a":1}' },
      ],
    });
    expect(r.errors).toEqual([]);
    expect(r.claims).toEqual({ s: '42', n: 42, b: true, j: { a: 1 } });
  });

  test.each(['__proto__', 'constructor', 'toString'])('keeps a custom claim named %s as an own property', (key) => {
    const r = v({ custom: [{ key, type: 'json', value: '{"a":1}' }] });
    expect(r.errors).toEqual([]);
    const roundTripped = JSON.parse(JSON.stringify(r.claims));
    expect(Object.prototype.hasOwnProperty.call(roundTripped, key)).toBe(true);
    expect(roundTripped[key]).toEqual({ a: 1 });
  });

  test('rejects malformed JSON in a custom claim', () => {
    expect(errorFields({ custom: [{ key: 'j', type: 'json', value: '{bad' }] })).toContain('custom');
  });

  test('warns, but does not error, on an expired exp', () => {
    const r = v({ claims: { exp: NOW - 10 } });
    expect(r.errors).toEqual([]);
    expect(r.warnings.join(' ')).toContain('expired');
  });

  test('warns on a future nbf', () => {
    const r = v({ claims: { nbf: NOW + 3600 } });
    expect(r.errors).toEqual([]);
    expect(r.warnings.join(' ')).toContain('not yet valid');
  });

  test.each([null, 'str', 5, []])('reports a single error for non-object input %j', (input) => {
    expect(v(input).errors).toHaveLength(1);
  });
});

describe('FIELDS', () => {
  test('lists every registered claim and header parameter with friendly names', () => {
    const byName = Object.fromEntries(FIELDS.map((f) => [f.name, f]));
    expect(byName.iss.label).toBe('Issuer');
    expect(byName.exp.label).toBe('Expiration Time');
    expect(byName.iat.label).toBe('Issued At');
    expect(byName.jti.label).toBe('JWT ID');
    for (const n of ['kid', 'typ', 'cty', 'x5t', 'x5t#S256', 'x5c', 'x5u', 'jku', 'jwk', 'crit']) {
      expect(byName[n]?.group).toBe('header');
    }
    expect(FIELDS.filter((f) => f.placement === 'top').map((f) => f.name)).toEqual([
      'iss', 'sub', 'aud', 'exp', 'iat',
    ]);
    for (const f of FIELDS) {
      expect(f.tooltip.length).toBeGreaterThan(10);
      expect(f.restriction.length).toBeGreaterThan(0);
    }
  });
});
