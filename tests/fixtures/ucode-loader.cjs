'use strict';
// Load complete production modules, translating only the ucode subset used here.
const fs = require('node:fs');
const path = require('node:path');
const repository = path.resolve(__dirname, '../..');
function translate(source) {
 return source.replace(/^import .* from '[^']+';\r?\n/gm, '')
  .replaceAll('[[:cntrl:]]', '[\\x00-\\x1f\\x7f]')
  .replace(/for\s*\(let (\w+) in /g, 'for(let $1 of ')
  .replace(/\b0([0-7]{3})\b/g, '0o$1');
}
const builtins = {
 type: v => Array.isArray(v) ? 'array' : v == null ? 'null' : typeof v === 'number' ? 'int' : typeof v,
 length: v => v?.length ?? Object.keys(v || {}).length,
 match: (v, r) => String(v).match(r), split: (v, s) => v.split(s), index: (v, x) => v.indexOf(x),
 int: (v, radix = 10) => Number.parseInt(v, radix), push: (a, v) => a.push(v), join: (s, a) => a.join(s),
 json: JSON.parse, keys: Object.keys, lc: s => s.toLowerCase(), slice: (a, n, end) => a.slice(n, end),
 trim: s => s.trim(), replace: (s, expression, value) => s.replace(expression, value),
 sprintf: (s, n) => s === '%J' ? JSON.stringify(n) : s === '%c' ? String.fromCharCode(n) :
  s === '%02X' ? n.toString(16).toUpperCase().padStart(2, '0') : s.replace('%d', String(n)),
 die: message => { throw new Error(message); }
};
function createLoader(overrides = {}, moduleOverrides = {}) {
 const loaded = new Map(), loading = new Set();
 function resolve(file) {
  if (!file.startsWith('/usr/libexec/')) return path.resolve(repository, file);
  const name = path.basename(file);
  for (const folder of ['configs/templates', 'configs/remote-proxy', 'configs/tailscale']) {
   const candidate = path.join(repository, folder, name);
   if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error('Production module unavailable: ' + file);
 }
 function load(file) {
  if (Object.hasOwn(moduleOverrides, file)) return moduleOverrides[file];
  const resolved = resolve(file);
  if (loaded.has(resolved)) return loaded.get(resolved);
  if (loading.has(resolved)) throw new Error('Circular production module load: ' + file);
  loading.add(resolved);
  try {
   const globals = {...builtins, ...overrides, loadfile: name => () => load(name)};
   const value = new Function(...Object.keys(globals), translate(fs.readFileSync(resolved, 'utf8')))(...Object.values(globals));
   loaded.set(resolved, value);
   return value;
  } finally { loading.delete(resolved); }
 }
 return load;
}
module.exports = {createLoader, translate, builtins};
