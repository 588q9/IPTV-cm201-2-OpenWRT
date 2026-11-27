'use strict';
// Three-way rollback: concurrent writers keep their own changes.
function member(values,value) {return index(values,value)>=0;}
function list(value) {return type(value)=='array'?value:value?[value]:[];}
function project_forward(s) {
 if (s['.type'] != 'forwarding' || s.src != 'lan' || !member(['wan','trusted'],s.dest)) return false;
 if (s.cm2012_ipv6 == '1') return true;
 if (!s['.anonymous'] || s.family != null) return false;
 let options = keys(s);
 for (let i = 0; i < length(options); i++)
  if (index(options[i],'.') != 0 && !member(['src','dest','family'],options[i])) return false;
 return true;
}
function equal(a,b) {
 if (a == null || b == null) return a == b;
 if (type(a) != type(b)) return false;
 if (type(a) == 'array') {
  if (length(a) != length(b)) return false;
  for (let i = 0; i < length(a); i++) if (!equal(a[i],b[i])) return false;
  return true;
 }
 if (type(a) == 'object') {
  let names = keys(a), others = keys(b);
  // UCI indexing metadata is not configuration and may change on edits.
  for (let i = 0; i < length(names); i++) if (names[i] == '.type' || index(names[i],'.') != 0)
   if (!equal(a[names[i]],b[names[i]])) return false;
  for (let i = 0; i < length(others); i++) if (others[i] == '.type' || index(others[i],'.') != 0)
   if (!equal(a[others[i]],b[others[i]])) return false;
  return true;
 }
 return a == b;
}
function untracked_anonymous(s) { return s['.anonymous'] && s['.type'] != 'zone' && !project_forward(s); }
function restore_diff(before,applied,current) {
 let result = [], names = keys(before), after_names = keys(applied), untouched = [];
 // Anonymous cfg identifiers change with position. Pair untouched content first.
 for (let i = 0; i < length(names); i++) {
  let b = before[names[i]];
  if (!untracked_anonymous(b)) continue;
  let matches = [];
  for (let j = 0; j < length(after_names); j++) {
   let a = applied[after_names[j]];
   if (a['.anonymous'] && equal(b,a)) push(matches,after_names[j]);
  }
  if (length(matches) != 1 || member(untouched,matches[0])) die('Ambiguous anonymous UCI identity; journal retained');
  push(untouched,matches[0]);
 }
 for (let i = 0; i < length(after_names); i++) {
  let a = applied[after_names[i]];
  if (untracked_anonymous(a) && !member(untouched,after_names[i]))
   die('Unmatched anonymous UCI identity; journal retained');
 }

 for (let i = 0; i < length(after_names); i++) if (!member(names,after_names[i])) push(names,after_names[i]);
 for (let i = 0; i < length(names); i++) {
  let name = names[i], b = before[name], a = applied[name], live = current[name];
  if ((b && untracked_anonymous(b)) || member(untouched,name) || equal(b,a)) continue;
  if (!b) {
   if (equal(live,a)) push(result,{section:name,remove:true});
   continue;
  }
  // Another writer deleted a section that our transaction only edited.
  if (a && !live) continue;
  if (!a && live) continue;
  let options = b ? keys(b) : [], after_options = a ? keys(a) : [];
  for (let j = 0; j < length(after_options); j++) if (!member(options,after_options[j])) push(options,after_options[j]);
  for (let j = 0; j < length(options); j++) {
   let key = options[j];
   if (key != '.type' && index(key,'.') == 0) continue;
   let old = b ? b[key] : null, changed = a ? a[key] : null, now = live ? live[key] : null;
   if (!equal(old,changed) && equal(now,changed)) push(result,{section:name,option:key,value:old == null ? null : old});
   else if (!equal(old,changed) && type(now) == 'array' && (type(old) == 'array' || type(changed) == 'array')) {
    let previous = list(old), added = list(changed), merged = [];
    for (let k = 0; k < length(now); k++)
     if (!member(added,now[k]) || member(previous,now[k])) push(merged,now[k]);
    for (let k = 0; k < length(previous); k++)
     if (!member(added,previous[k]) && !member(merged,previous[k])) push(merged,previous[k]);
    if (!equal(merged,now)) push(result,{section:name,option:key,value:length(merged) ? merged : null});
   }
  }
 }
 return result;
}
function section_key(s) {
 if (s['.type'] == 'zone') return '@zone:' + (s.cm2012_zone_id || s.name);
 if (s['.anonymous'] && project_forward(s)) return '@forwarding:' + s.src + ':' + s.dest;
 return s['.name'];
}
return {restore_diff,section_key,project_forward,equal};
