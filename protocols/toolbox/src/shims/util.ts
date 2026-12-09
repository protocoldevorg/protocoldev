/**
 * Browser shim for the Node.js `util` module.
 *
 * `xml-crypto` calls `util.deprecate` when it creates the warning helpers of
 * its canonicalization implementations. Vite replaces the Node.js built-in
 * with an empty module in the browser, so the toolbox maps the module to this
 * shim. Only `deprecate` is used by the bundled dependencies.
 */

export function deprecate<T extends (...args: never[]) => void>(fn: T, _message: string, _code?: string): T {
  return fn;
}

export default { deprecate };
