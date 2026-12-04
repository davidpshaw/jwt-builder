export type CustomType = 'string' | 'number' | 'boolean' | 'json';
export type AutofillKey = 'kid' | 'x5t' | 'x5t#S256' | 'x5c' | 'jwk';

export interface SignRequest {
  claims: Partial<{ iss: string; sub: string; aud: string | string[]; exp: number; nbf: number; iat: number; jti: string }>;
  custom: { key: string; type: CustomType; value: string }[];
  header: Partial<{
    kid: string; typ: string; cty: string; x5t: string; 'x5t#S256': string;
    x5c: string[]; x5u: string; jku: string; jwk: object; crit: string[];
  }>;
  autofill: Partial<Record<AutofillKey, boolean>>;
}

export interface ValidationError { field: string; message: string }

export interface Validated {
  errors: ValidationError[];
  warnings: string[];
  claims: Record<string, unknown>;
  header: Record<string, unknown>;
}

const REGISTERED = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti'];
const AUTOFILL_KEYS: AutofillKey[] = ['kid', 'x5t', 'x5t#S256', 'x5c', 'jwk'];
/** Type guard: a plain JSON object (not null, not an array). */
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
/** Type guard: a string. */
const isStr =(x: unknown): x is string => typeof x === 'string';

/**
 * Whether a string parses as an http or https URL.
 * @param s - candidate URL text
 */
function isHttpUrl(s: string): boolean {
  try {
    const u = new URL(s);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Keeps only recognised autofill toggles that are exactly `true`.
 * @param input - untrusted `autofill` value from a request body
 * @returns a sanitised autofill map
 */
export function normalizeAutofill(input: unknown): SignRequest['autofill'] {
  const out: SignRequest['autofill'] = {};
  if (!isObj(input)) return out;
  for (const k of AUTOFILL_KEYS) if (input[k] === true) out[k] = true;
  return out;
}

/**
 * Type-checks a sign request and builds the payload and header. Semantic problems
 * (expired exp, future nbf) become warnings, never errors.
 * @param req - untrusted request body
 * @param nowSeconds - current time as NumericDate, for the warnings
 * @returns errors, warnings, and the final claims and header objects
 */
export function validateSignRequest(req: unknown, nowSeconds: number): Validated {
  const errors: ValidationError[] = [];
  const warnings: string[] = [];
  // Null prototype so a custom claim named "__proto__" becomes a real own property
  // instead of silently changing the prototype (and vanishing from the token).
  const claims: Record<string, unknown> = Object.create(null);
  const header: Record<string, unknown> = {};
  /** Records a validation error against a field. */
  const err = (field: string, message: string) => errors.push({ field, message });

  if (!isObj(req)) {
    err('', 'Request must be a JSON object');
    return { errors, warnings, claims, header };
  }

  const c = isObj(req.claims) ? req.claims : {};
  for (const name of ['iss', 'sub', 'jti'] as const) {
    if (c[name] === undefined) continue;
    if (!isStr(c[name])) err(name, `${name} must be a string`);
    else claims[name] = c[name];
  }
  if (c.aud !== undefined) {
    const a = c.aud;
    if (isStr(a) && a !== '') claims.aud = a;
    else if (Array.isArray(a) && a.length > 0 && a.every((x) => isStr(x) && x !== '')) claims.aud = a;
    else err('aud', 'aud must be a non-empty string, or a non-empty list of non-empty strings');
  }
  for (const name of ['exp', 'nbf', 'iat'] as const) {
    if (c[name] === undefined) continue;
    const n = c[name];
    if (typeof n === 'number' && Number.isInteger(n) && n >= 0) claims[name] = n;
    else err(name, `${name} must be a NumericDate: a non-negative integer number of seconds since 1970`);
  }

  const h = isObj(req.header) ? req.header : {};
  for (const name of ['kid', 'typ', 'cty', 'x5t', 'x5t#S256'] as const) {
    if (h[name] === undefined) continue;
    if (isStr(h[name])) header[name] = h[name];
    else err(name, `${name} must be a string`);
  }
  for (const name of ['x5u', 'jku'] as const) {
    if (h[name] === undefined) continue;
    if (isStr(h[name]) && isHttpUrl(h[name])) header[name] = h[name];
    else err(name, `${name} must be an http or https URL`);
  }
  for (const name of ['x5c', 'crit'] as const) {
    if (h[name] === undefined) continue;
    const l = h[name];
    if (Array.isArray(l) && l.length > 0 && l.every((x) => isStr(x) && x !== '')) header[name] = l;
    else err(name, `${name} must be a non-empty list of non-empty strings`);
  }
  if (h.jwk !== undefined) {
    if (isObj(h.jwk)) header.jwk = h.jwk;
    else err('jwk', 'jwk must be a JSON object');
  }

  const rows = req.custom === undefined ? [] : req.custom;
  if (!Array.isArray(rows)) {
    err('custom', 'custom must be a list');
  } else {
    const seen = new Set<string>();
    rows.forEach((row, i) => {
      const where = `custom claim ${i + 1}`;
      if (!isObj(row) || !isStr(row.key) || row.key.trim() === '' || !isStr(row.value)) {
        return err('custom', `${where}: needs a key and a value`);
      }
      const key = row.key;
      if (REGISTERED.includes(key)) return err('custom', `${where}: "${key}" is a registered claim; use its own field`);
      if (seen.has(key)) return err('custom', `${where}: duplicate key "${key}"`);
      seen.add(key);
      switch (row.type) {
        case 'string':
          claims[key] = row.value;
          break;
        case 'number': {
          const n = Number(row.value);
          if (row.value.trim() === '' || !Number.isFinite(n)) return err('custom', `${where}: "${key}" must be a number`);
          claims[key] = n;
          break;
        }
        case 'boolean':
          if (row.value !== 'true' && row.value !== 'false') return err('custom', `${where}: "${key}" must be true or false`);
          claims[key] = row.value === 'true';
          break;
        case 'json':
          try {
            claims[key] = JSON.parse(row.value);
          } catch {
            err('custom', `${where}: "${key}" is not valid JSON`);
          }
          break;
        default:
          err('custom', `${where}: unknown type`);
      }
    });
  }

  const exp = claims.exp, nbf = claims.nbf, iat = claims.iat;
  if (typeof exp === 'number' && exp <= nowSeconds) warnings.push('exp is in the past: this token is already expired');
  if (typeof nbf === 'number' && nbf > nowSeconds) warnings.push('nbf is in the future: this token is not yet valid');
  if (typeof iat === 'number' && iat > nowSeconds) warnings.push('iat is in the future');
  if (typeof exp === 'number' && typeof nbf === 'number' && exp <= nbf) warnings.push('exp is not after nbf: the token can never be valid');

  return { errors, warnings, claims, header };
}
