/**
 * Where to go back to after signing in or creating a profile (`?return=`).
 *
 * The value comes from the link, so anyone can write it. Only the ecosystem's own pages over
 * https (and a local dev server) are accepted: `javascript:` would run code in this origin, and
 * any other site would be an open redirect right after typing a password.
 */
/**
 * @param {string | null | undefined} raw
 * @returns {string} the safe absolute URL, or '' when it is not acceptable
 */
export function safeReturnUrl (raw) {
  if (!raw) return ''
  let u
  try { u = new URL(raw) } catch { return '' }
  if (u.username || u.password) return ''
  const h = u.hostname
  if (u.protocol === 'https:' && (h === 'dotrino.com' || h.endsWith('.dotrino.com'))) return u.href
  if ((u.protocol === 'http:' || u.protocol === 'https:') && (h === 'localhost' || h === '127.0.0.1')) return u.href
  return ''
}
