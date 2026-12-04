/**
 * Turns the server's field errors into a map the form can display. Errors for fields the
 * form does not show (for example a signing failure reported against "header") go to the
 * `_other` slot, which is always rendered, so no error is ever invisible.
 * @param {{field: string, message: string}[]} errors - the server's `errors` array
 * @param {string[]} knownFields - names of the fields the form renders
 * @returns {Record<string, string>} field name (or `custom`, `_other`) to message
 */
export function mapServerErrors(errors, knownFields) {
  const out = {};
  for (const e of errors) {
    const shown = e.field === 'custom' || knownFields.includes(e.field);
    const key = shown ? e.field : '_other';
    out[key] = out[key] ? `${out[key]}; ${e.message}` : e.message;
  }
  return out;
}
