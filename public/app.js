import { describeDate, parseDateInput } from './lib/dates.js';
import { mapServerErrors } from './lib/errors.js';

/** Header fields that can be filled from the built-in certificate. */
const AUTOFILL = ['kid', 'x5t', 'x5t#S256', 'x5c', 'jwk'];
const URL_FIELDS = ['x5u', 'jku'];
const DATE_FIELDS = ['exp', 'nbf', 'iat'];

/**
 * Current time as NumericDate seconds.
 * @returns {number}
 */
const nowSeconds = () => Math.floor(Date.now() / 1000);

/**
 * Splits text into trimmed, non-empty items on the given separator.
 * @param {string} text
 * @param {RegExp} sep
 * @returns {string[]}
 */
const splitList = (text, sep) => text.split(sep).map((s) => s.trim()).filter(Boolean);

/**
 * Whether a string is an http(s) URL.
 * @param {string} s
 * @returns {boolean}
 */
function isHttpUrl(s) {
  try {
    return ['http:', 'https:'].includes(new URL(s).protocol);
  } catch {
    return false;
  }
}

/**
 * Alpine component for the whole page: theme, tabs, and the Build form.
 * @returns {object} Alpine data object
 */
function workbench() {
  let rowId = 0;
  let timer = null;
  let seq = 0;
  let decodeTimer = null;
  let decodeSeq = 0;
  return {
    AUTOFILL,
    tab: 'build',
    theme: localStorage.getItem('jwtw-theme') || 'system',
    fields: [],
    values: {},
    resolved: {},
    pending: {},
    fieldErrors: {},
    serverErrors: {},
    autofill: {},
    custom: [],
    token: '',
    warnings: [],
    copied: false,

    /** Fields grouped for display: common claims pinned open, the rest collapsed. */
    get groups() {
      /** Fields matching a predicate. */
      const by = (pred) => this.fields.filter(pred);
      return [
        { id: 'top', title: 'Common claims', pinned: true, fields: by((f) => f.placement === 'top') },
        { id: 'claims', title: 'Other registered claims', pinned: false, fields: by((f) => f.group === 'claim' && f.placement === 'accordion') },
        { id: 'header', title: 'Header parameters', pinned: false, fields: by((f) => f.group === 'header') },
      ];
    },

    /** The token split into its three segments for colour-coding. */
    get segs() {
      return this.token.split('.');
    },

    /** Loads field metadata, sets up state, and starts watching the form. */
    async init() {
      this.fields = await (await fetch('/api/fields')).json();
      for (const f of this.fields) this.values[f.name] = '';
      for (const k of AUTOFILL) this.autofill[k] = false;
      this.$watch(() => JSON.stringify([this.values, this.autofill, this.custom]), () => this.schedule());
      this.$watch(() => [this.decodeInput, this.decodeKey], () => this.scheduleDecode());
      this.$watch('tab', (t) => {
        if (t === 'key' && !this.keyData) this.loadKeys();
      });
      this.refresh();
    },

    /**
     * Applies and persists a theme choice (light, dark or system).
     * @param {string} t
     */
    setTheme(t) {
      this.theme = t;
      localStorage.setItem('jwtw-theme', t);
      document.documentElement.dataset.theme = t;
    },

    /**
     * The visible error for a field, local or from the server.
     * @param {string} name
     * @returns {string|undefined}
     */
    errorFor(name) {
      return this.fieldErrors[name] || this.serverErrors[name];
    },

    /**
     * Resolves a date field's text to a frozen NumericDate when the user finishes editing it.
     * @param {{name: string, restriction: string}} f
     */
    commitDate(f) {
      const text = (this.values[f.name] || '').trim();
      delete this.resolved[f.name];
      if (text === '') return;
      const n = parseDateInput(text, nowSeconds());
      if (n === null) return;
      this.values[f.name] = String(n);
      this.resolved[f.name] = describeDate(n);
    },

    /** Adds an empty custom-claim row. */
    addRow() {
      this.custom.push({ id: ++rowId, key: '', type: 'string', value: '' });
    },

    /**
     * Removes a custom-claim row.
     * @param {number} i
     */
    removeRow(i) {
      this.custom.splice(i, 1);
    },

    /**
     * Placeholder text hinting at the value format for a row's type.
     * @param {{type: string}} row
     * @returns {string}
     */
    rowPlaceholder(row) {
      return { string: 'text', number: '42', boolean: 'true or false', json: '{"a": 1} or [1, 2]' }[row.type];
    },

    /**
     * Type-check a custom row's value in the browser.
     * @param {{key: string, type: string, value: string}} row
     * @returns {string} error message, or '' when fine
     */
    rowError(row) {
      if (row.value === '' && row.key === '') return '';
      if (row.key.trim() === '') return 'Give this claim a name';
      if (row.type === 'number' && (row.value.trim() === '' || !Number.isFinite(Number(row.value)))) return 'Must be a number';
      if (row.type === 'boolean' && row.value !== 'true' && row.value !== 'false') return 'Must be true or false';
      if (row.type === 'json') {
        try {
          JSON.parse(row.value);
        } catch {
          return 'Must be valid JSON';
        }
      }
      return '';
    },

    /**
     * Builds the /api/sign request from the form and collects client-side errors.
     * @returns {{req: object, errors: Record<string,string>, pending: Record<string,boolean>}}
     */
    buildRequest() {
      const errors = {};
      const pending = {};
      const claims = {};
      const header = {};
      /** Trimmed text of a form field. */
      const v = (n) => (this.values[n] || '').trim();

      for (const n of ['iss', 'sub', 'jti']) if (v(n)) claims[n] = v(n);
      if (v('aud')) {
        const list = splitList(v('aud'), /,/);
        claims.aud = list.length === 1 ? list[0] : list;
      }
      for (const n of DATE_FIELDS) {
        if (!v(n)) continue;
        if (/^\d+$/.test(v(n))) claims[n] = Number(v(n));
        else if (parseDateInput(v(n), nowSeconds()) === null) errors[n] = this.fields.find((f) => f.name === n).restriction;
        else pending[n] = true;
      }
      for (const n of ['kid', 'typ', 'cty', 'x5t', 'x5t#S256']) if (v(n)) header[n] = v(n);
      for (const n of URL_FIELDS) {
        if (!v(n)) continue;
        if (isHttpUrl(v(n))) header[n] = v(n);
        else errors[n] = 'Must be an http or https URL';
      }
      for (const n of ['x5c', 'crit']) if (v(n)) header[n] = splitList(this.values[n], /\r?\n/);
      if (v('jwk')) {
        try {
          const j = JSON.parse(v('jwk'));
          if (typeof j !== 'object' || j === null || Array.isArray(j)) throw new Error();
          header.jwk = j;
        } catch {
          errors.jwk = 'Must be a JSON object';
        }
      }

      const custom = this.custom.filter((r) => r.key !== '' || r.value !== '').map(({ key, type, value }) => ({ key, type, value }));
      if (this.custom.some((r) => this.rowError(r))) errors.custom = 'Fix the highlighted custom claims';
      const autofill = {};
      for (const k of AUTOFILL) if (this.autofill[k]) autofill[k] = true;
      return { req: { claims, header, custom, autofill }, errors, pending };
    },

    /** Debounces regeneration of the token while the user types. */
    schedule() {
      clearTimeout(timer);
      timer = setTimeout(() => this.refresh(), 300);
    },

    /** Re-validates locally, then asks the server to sign; the latest request wins. */
    async refresh() {
      const { req, errors, pending } = this.buildRequest();
      this.fieldErrors = errors;
      this.pending = pending;
      if (Object.keys(errors).length || Object.keys(pending).length) {
        if (Object.keys(errors).length) this.token = '';
        return;
      }
      const mine = ++seq;
      let res;
      let body;
      try {
        res = await fetch('/api/sign', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(req) });
        body = await res.json();
      } catch {
        this.serverErrors = { _other: 'Could not reach the server' };
        this.token = '';
        return;
      }
      if (mine !== seq) return;
      if (res.ok) {
        this.token = body.token;
        this.warnings = body.warnings;
        this.serverErrors = {};
      } else {
        this.token = '';
        this.warnings = [];
        this.serverErrors = mapServerErrors(
          body.errors || [{ field: '', message: body.error || 'Request failed' }],
          this.fields.map((f) => f.name),
        );
      }
    },

    /** Copies the current token to the clipboard and flashes a confirmation. */
    async copy() {
      await navigator.clipboard.writeText(this.token);
      this.copied = true;
      setTimeout(() => (this.copied = false), 1500);
    },

    // ---- Decode tab ----
    decodeInput: '',
    decodeKey: '',
    decoded: null,
    decodeError: '',

    /** Moves the built token into the Decode tab and decodes it. */
    sendToDecode() {
      this.decodeInput = this.token;
      this.tab = 'decode';
    },

    /** Debounces decoding while the user pastes or edits the token or key. */
    scheduleDecode() {
      clearTimeout(decodeTimer);
      decodeTimer = setTimeout(() => this.runDecode(), 300);
    },

    /** Sends the pasted token (and optional key) to /api/decode and stores the result or error. */
    async runDecode() {
      const mine = ++decodeSeq;
      if (this.decodeInput.trim() === '') {
        this.decoded = null;
        this.decodeError = '';
        return;
      }
      let res;
      let body;
      try {
        res = await fetch('/api/decode', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ token: this.decodeInput, key: this.decodeKey }),
        });
        body = await res.json();
      } catch {
        if (mine === decodeSeq) this.decodeError = 'Could not reach the server';
        return;
      }
      if (mine !== decodeSeq) return;
      if (res.ok) {
        this.decoded = body;
        this.decodeError = '';
      } else {
        this.decoded = null;
        this.decodeError = body.error || 'Could not decode that token';
      }
    },

    /**
     * Friendly label for a claim or header name, or '' when it is not a registered one.
     * @param {string} name
     * @param {'claim'|'header'} group
     * @returns {string}
     */
    labelFor(name, group) {
      return this.fields.find((f) => f.name === name && f.group === group)?.label || '';
    },

    /**
     * Rows for the decoded header or payload table: friendly name, raw name, value, readable date.
     * @param {object|string|undefined} obj
     * @param {'claim'|'header'} group
     * @returns {{name: string, label: string, value: string, date: string}[]}
     */
    rowsOf(obj, group) {
      if (!obj || typeof obj !== 'object') return [];
      return Object.entries(obj).map(([name, v]) => ({
        name,
        label: this.labelFor(name, group),
        value: typeof v === 'string' ? v : JSON.stringify(v),
        date: group === 'claim' && DATE_FIELDS.includes(name) && Number.isInteger(v) ? describeDate(v) : '',
      }));
    },

    /**
     * Plain-language summary of a verification result.
     * @returns {{text: string, cls: string}}
     */
    get verdict() {
      const s = this.decoded?.verify.signature;
      if (s === 'valid') return { text: 'Signature valid', cls: 'ok' };
      if (s === 'invalid') return { text: 'Signature INVALID', cls: 'bad' };
      return { text: 'Signature not verified', cls: 'warn' };
    },

    // ---- Public key tab ----
    keyData: null,
    keyError: '',

    /** Fetches the PEM public key, certificate and JWKS from the public endpoints. */
    async loadKeys() {
      try {
        const [pem, cert, jwks] = await Promise.all([
          fetch('/public-key.pem').then((r) => r.text()),
          fetch('/cert.pem').then((r) => r.text()),
          fetch('/.well-known/jwks.json').then((r) => r.json()),
        ]);
        this.keyData = { pem, cert, jwks: JSON.stringify(jwks, null, 2) };
        this.keyError = '';
      } catch {
        this.keyError = 'Could not load the public key';
      }
    },

    /**
     * Copies text to the clipboard.
     * @param {string} text
     */
    async copyText(text) {
      await navigator.clipboard.writeText(text);
    },

    /**
     * Downloads text as a file in the browser.
     * @param {string} filename
     * @param {string} text
     */
    download(filename, text) {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      a.download = filename;
      a.click();
      URL.revokeObjectURL(a.href);
    },
  };
}

document.addEventListener('alpine:init', () => window.Alpine.data('workbench', workbench));
