export type FieldType = 'string' | 'uri' | 'string-or-list' | 'numeric-date' | 'json' | 'string-list';

export interface FieldMeta {
  name: string;
  label: string;
  group: 'claim' | 'header';
  placement: 'top' | 'accordion';
  type: FieldType;
  tooltip: string;
  restriction: string;
}

const NUMERIC_DATE = 'NumericDate: integer seconds since 1970-01-01 UTC (or "now", "+1h", an ISO date)';

export const FIELDS: FieldMeta[] = [
  { name: 'iss', label: 'Issuer', group: 'claim', placement: 'top', type: 'string',
    tooltip: 'Identifies who issued the token, usually a URL or name for your auth service. Receivers often check it matches the issuer they trust.',
    restriction: 'String or URI' },
  { name: 'sub', label: 'Subject', group: 'claim', placement: 'top', type: 'string',
    tooltip: 'Identifies who the token is about, typically a user ID. It should be unique within the issuer.',
    restriction: 'String' },
  { name: 'aud', label: 'Audience', group: 'claim', placement: 'top', type: 'string-or-list',
    tooltip: 'Identifies who the token is intended for. A receiving service should reject tokens that do not name it.',
    restriction: 'String, or a list of strings separated by commas' },
  { name: 'exp', label: 'Expiration Time', group: 'claim', placement: 'top', type: 'numeric-date',
    tooltip: 'The moment after which the token must not be accepted. Receivers compare it against their clock.',
    restriction: NUMERIC_DATE },
  { name: 'iat', label: 'Issued At', group: 'claim', placement: 'top', type: 'numeric-date',
    tooltip: 'When the token was created. Useful for working out how old a token is.',
    restriction: NUMERIC_DATE },
  { name: 'nbf', label: 'Not Before', group: 'claim', placement: 'accordion', type: 'numeric-date',
    tooltip: 'The moment before which the token must not be accepted. Lets you issue a token that only becomes valid later.',
    restriction: NUMERIC_DATE },
  { name: 'jti', label: 'JWT ID', group: 'claim', placement: 'accordion', type: 'string',
    tooltip: 'A unique identifier for this token. Receivers can use it to detect replayed tokens.',
    restriction: 'String, unique per token' },
  { name: 'kid', label: 'Key ID', group: 'header', placement: 'accordion', type: 'string',
    tooltip: 'Hints which key signed the token so a receiver can pick the right verification key. Defaults to this app\'s key ID.',
    restriction: 'String' },
  { name: 'typ', label: 'Type', group: 'header', placement: 'accordion', type: 'string',
    tooltip: 'Declares the media type of the token. Almost always "JWT".',
    restriction: 'String (default JWT)' },
  { name: 'cty', label: 'Content Type', group: 'header', placement: 'accordion', type: 'string',
    tooltip: 'Describes the content when the payload is itself another token or document, for example "JWT" for nested tokens.',
    restriction: 'String (media type)' },
  { name: 'x5t', label: 'X.509 Thumbprint (SHA-1)', group: 'header', placement: 'accordion', type: 'string',
    tooltip: 'SHA-1 fingerprint of the signing certificate, base64url encoded. Lets a receiver match the certificate.',
    restriction: 'String, base64url' },
  { name: 'x5t#S256', label: 'X.509 Thumbprint (SHA-256)', group: 'header', placement: 'accordion', type: 'string',
    tooltip: 'SHA-256 fingerprint of the signing certificate, base64url encoded. The preferred form of x5t.',
    restriction: 'String, base64url' },
  { name: 'x5c', label: 'X.509 Certificate Chain', group: 'header', placement: 'accordion', type: 'string-list',
    tooltip: 'The signing certificate (and optionally its chain) embedded in the token, base64 DER encoded, leaf first.',
    restriction: 'List of base64 strings, one per line' },
  { name: 'x5u', label: 'X.509 URL', group: 'header', placement: 'accordion', type: 'uri',
    tooltip: 'A URL where the signing certificate can be downloaded. This app never fetches it.',
    restriction: 'URL (http or https)' },
  { name: 'jku', label: 'JWK Set URL', group: 'header', placement: 'accordion', type: 'uri',
    tooltip: 'A URL of a JWK Set containing the signing key. This app never fetches it.',
    restriction: 'URL (http or https)' },
  { name: 'jwk', label: 'JSON Web Key', group: 'header', placement: 'accordion', type: 'json',
    tooltip: 'The public signing key embedded in the token as a JSON object.',
    restriction: 'JSON object' },
  { name: 'crit', label: 'Critical Extensions', group: 'header', placement: 'accordion', type: 'string-list',
    tooltip: 'Lists header parameters a receiver must understand, or reject the token. Use with care.',
    restriction: 'List of strings, one per line' },
];
