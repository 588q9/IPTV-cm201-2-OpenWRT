'use strict';
// Optional bounded cache. Native filesystem and hash boundaries are explicit.
function create(io,state) {
 const readfile=io.readfile,mkdir=io.mkdir,rmdir=io.rmdir,lstat=io.lstat,unlink=io.unlink,lsdir=io.lsdir,chmod=io.chmod,sha256=io.sha256,write=io.write;
function provider_cache_now() {
 let value=match(readfile('/proc/uptime')||'',/^([0-9]{1,12})(\.[0-9]+)? /);return value?int(value[1]):null;
}
function provider_cache_lock() {
 // A busy or interrupted cache owner only disables this optional optimization.
 try {return mkdir(state+'/provider-cache.lock',0700);}catch(error) {return false;}
}
function provider_cache_unlock() {try {rmdir(state+'/provider-cache.lock');}catch(error) {}}
function provider_cache_drop(key) {
 if(!match(key,/^[a-f0-9]{64}$/))return false;
 let ok=true;
 for(let suffix in ['.body','.meta','.body.new','.meta.new']) {
  let path=state+'/provider-cache/'+key+suffix;if(lstat(path) && !unlink(path))ok=false;
 }
 return ok;
}
function provider_cache_remove(key) {
 if(!provider_cache_lock())return;
 try {provider_cache_drop(key);}catch(error) {}
 provider_cache_unlock();
}
function provider_cache_trim(cache,extra,count) {
 while(cache.bytes+extra>16777216 || cache.count+count>64) {
  let oldest=null;for(let row in cache.rows)if(!row.removed && (!oldest || row.created<oldest.created))oldest=row;
  if(!oldest || !provider_cache_drop(oldest.key))return false;
  oldest.removed=true;cache.bytes-=oldest.bytes;cache.count--;
 }
 return true;
}
function provider_cache_scan(wanted) {
 let directory=state+'/provider-cache',now=provider_cache_now(),s=lstat(directory);
 if(now==null || (s && s.type!='directory'))return null;
 if(!s && !mkdir(directory,0700))return null;
 if(!chmod(directory,0700))return null;
 let files=lsdir(directory),seen={},rows=[],bytes=0;
 if(type(files)!='array' || length(files)>512)return null;
 for(let name in files) {
  let m=match(name,/^([a-f0-9]{64})\.(body|meta)(\.new)?$/);if(!m || m[0]!=name)return null;seen[m[1]]=true;
 }
 for(let key in keys(seen)) {
  let prefix=directory+'/'+key,body=lstat(prefix+'.body'),meta=lstat(prefix+'.meta'),record=null,source=null;
  if(body?.type=='file' && meta?.type=='file' && body.size>0 && body.size<=4194304 && meta.size>0 && meta.size<=512 &&
     !lstat(prefix+'.body.new') && !lstat(prefix+'.meta.new')) {
   try {
    record=json(readfile(prefix+'.meta'));
    if(type(record)!='object' || length(keys(record))!=3 || type(record.created)!='int' || record.created<0 || record.created>now || now-record.created>=3600 ||
       type(record.size)!='int' || record.size!=body.size || type(record.hash)!='string' || !match(record.hash,/^[a-f0-9]{64}$/))record=null;
    if(record) {source=readfile(prefix+'.body');if(type(source)!='string' || length(source)!=record.size || sha256(source)!=record.hash)record=null;}
   } catch(error) {record=null;}
  }
  if(!record) {if(!provider_cache_drop(key))return null;continue;}
  let size=body.size+meta.size;bytes+=size;push(rows,{key,created:record.created,bytes:size,source:key==wanted?source:null});
 }
 let cache={rows,bytes,count:length(rows),now};return provider_cache_trim(cache,0,0)?cache:null;
}
function provider_cache_get(key) {
 if(!provider_cache_lock())return null;
 let source=null;
 try {
  let cache=provider_cache_scan(key);
  if(cache)for(let row in cache.rows)if(!row.removed && row.key==key)source=row.source;
 } catch(error) {}
 provider_cache_unlock();return source;
}
function provider_cache_store(key,source) {
 let cache=provider_cache_scan();if(!cache)return;
 for(let row in cache.rows)if(!row.removed && row.key==key) {if(!provider_cache_drop(key))return;row.removed=true;cache.bytes-=row.bytes;cache.count--;}
 let record=sprintf('%J',{created:cache.now,size:length(source),hash:sha256(source)});
 if(!provider_cache_trim(cache,length(source)+length(record),1))return;
 let prefix=state+'/provider-cache/'+key;
 write(prefix+'.body',source);write(prefix+'.meta',record);
}
function provider_cache_put(key,source) {
 if(!match(key,/^[a-f0-9]{64}$/) || type(source)!='string' || !length(source) || length(source)>4194304 || !provider_cache_lock())return;
 try {
  provider_cache_store(key,source);
 } catch(error) {try {provider_cache_drop(key);}catch(cleanup) {}}
 provider_cache_unlock();
}
return {get:provider_cache_get,put:provider_cache_put,remove:provider_cache_remove};
}
return {create};
