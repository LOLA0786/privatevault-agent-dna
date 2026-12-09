// Object.hasOwn (ES2022), for browsers older than it (Safari before 15.4):
// the noble libraries call it while they set up their curves and hashes.
if (typeof Object.hasOwn !== "function") {
  Object.defineProperty(Object, "hasOwn", {
    value: (object, key) => Object.prototype.hasOwnProperty.call(object, key),
    configurable: true,
    writable: true,
  });
}
