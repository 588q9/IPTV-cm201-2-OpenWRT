'use strict';
// Pure IPv4 validation, network arithmetic and installed-route matching.
function ipv4(value) {
 if (type(value) != 'string' || !match(value, /^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/)) return null;
 let parts = split(value, '.'), n = 0;
 for (let i = 0; i < 4; i++) {
  let part = int(parts[i]); if (part > 255) return null; n = n * 256 + part;
 }
 return n;
}
function cidr(value) {
 if (type(value) != 'string') return null;
 let parts = split(value, '/');
 if (length(parts) != 2 || !match(parts[1], /^([1-9]|[12][0-9]|3[0-2])$/)) return null;
 let address = ipv4(parts[0]), prefix = int(parts[1]), block = 1;
 if (address == null) return null;
 for (let p = prefix; p < 32; p++) block *= 2;
 if (address % block != 0) return null;
 return { address, prefix, block };
}
function subnet(address, netmask) {
 // Accept both legacy ipaddr/netmask and the standard CIDR address form.
 let parts = split(address || '', '/'), n = ipv4(parts[0]), mask = ipv4(netmask || '255.255.255.0');
 if (n == null) return null;
 let block = 1, prefix = 32;
 if (length(parts) == 2) {
  if (!match(parts[1], /^([1-9]|[12][0-9]|3[0-2])$/)) return null;
  prefix = int(parts[1]); for (let p = prefix; p < 32; p++) block *= 2;
 } else {
  while (prefix > 0 && 4294967296 - block != mask) { prefix--; block *= 2; }
  if (!prefix) return null;
 }
 n -= n % block;
 let octets = [];
 for (let i = 0; i < 4; i++) { push(octets, '' + (n % 256)); n = int(n / 256); }
 return octets[3] + '.' + octets[2] + '.' + octets[1] + '.' + octets[0] + '/' + prefix;
}
function hex32le(n) {
 let result = '';
 for (let i = 0; i < 4; i++) { result += sprintf('%02X',n % 256); n = int(n / 256); }
 return result;
}
function installed(route, device, table) {
 let target = cidr(route.target);
 if (!target || !device) return false;
 let lines = split(table || '', '\n');
 for (let i = 1; i < length(lines); i++) {
  let f = split(lines[i], /[\t ]+/);
  if (length(f) >= 8 && f[0] == device && f[1] == hex32le(target.address) &&
      f[7] == hex32le(4294967296 - target.block) && f[6] == route.metric &&
      f[2] == hex32le(route.gateway ? ipv4(route.gateway) : 0) && (int(f[3],16) & 1)) return true;
 }
 return false;
}
return {ipv4,cidr,subnet,hex32le,installed};
