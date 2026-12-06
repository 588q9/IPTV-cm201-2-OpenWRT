'use strict';
// The updater carries this small protocol inline so replacing libraries is safe.
function valid(owner,token) {
 return !!match(owner || '',/^(network|tailscale|proxy|update|ipv6|remote)$/) &&
        !!match(token || '',/^[a-f0-9-]{36}$/);
}
function create(io) {
 const path='/tmp/cm2012-wifi/apply.lock';
 function record() {try {return json(io.read(path+'/owner') || 'null');}catch(error){return null;}}
 function held_by(owner,token) {
  let current=record();
  return valid(owner,token) && current?.owner==owner && current?.token==token;
 }
 function release(handle) {
  if (!handle || !held_by(handle.owner,handle.token)) return false;
  let entries=io.list(path);
  if (!entries || length(entries)!=1 || entries[0]!='owner') return false;
  return io.unlink(path+'/owner') && io.rmdir(path);
 }
 function acquire(owner,token) {
  if (!valid(owner,token)) return null;
  io.mkdir('/tmp/cm2012-wifi');
  if (!io.mkdir(path)) return null;
  let handle={owner,token};
  try {io.write(path+'/owner',sprintf('%J',handle));}
  catch(error) {io.unlink(path+'/owner');io.rmdir(path);die(error?.message || 'Lock publication failed');}
  return handle;
 }
 function inherited(token) {return held_by('update',token);}
 function delegated(token) {let current=record();return !!current && valid(current.owner,token) && current.token==token;}
 return {acquire,release,held_by,inherited,delegated};
}
function atomic_write(io,path,value) {
 let temp=path+'.new', file=io.open(temp,'w',0600),closed=false;
 if (!file) die('Atomic write unavailable');
 try {
  let written=file.write(value);closed=file.close();
  if (written!=length(value) || !closed || !io.chmod(temp,0600) || !io.rename(temp,path))
   die('Atomic write failed');
 } catch(error) {
  if (!closed) {try {file.close();}catch(close_error){}}
  io.unlink(temp);die(error?.message || 'Atomic write failed');
 }
}
return {create,atomic_write};
