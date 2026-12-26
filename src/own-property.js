/**
 * Reads and writes on plain objects keyed by names from a request or a stored
 * document. `target['__proto__'] = value` calls the prototype setter instead of
 * storing an entry, and `target['constructor']` answers with an inherited
 * function, so both sides go through here wherever a key is not ours.
 */

const setOwn = (target, key, value) => {
  if (key === '__proto__') {
    Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
  } else {
    target[key] = value;
  }
};

const getOwn = (target, key) => (Object.prototype.hasOwnProperty.call(target, key) ? target[key] : undefined);

module.exports = { getOwn, setOwn };
