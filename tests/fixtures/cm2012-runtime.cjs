// Production process and writer-lock contracts; OS effects use an isolated store.
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const load=require('./ucode-loader.cjs').createLoader();
const production=name=>load('/usr/libexec/'+name);
const processLib=production('cm2012-process-lib.uc');
if(process.argv[2]==='--lock') {
 const [root,action,owner,value]=process.argv.slice(3), target=p=>p.replace('/tmp/cm2012-wifi',root);
 const safe=fn=>{try{return fn()}catch{return false}};
 const io={read:p=>safe(()=>fs.readFileSync(target(p),'utf8'))||null,
  write:(p,v)=>fs.writeFileSync(target(p),v,{mode:0o600}),
  mkdir:p=>safe(()=>{fs.mkdirSync(target(p),{mode:0o700});return true}),
  list:p=>safe(()=>fs.readdirSync(target(p))),
  unlink:p=>safe(()=>{fs.unlinkSync(target(p));return true}),rmdir:p=>safe(()=>{fs.rmdirSync(target(p));return true})};
 const locks=production('cm2012-state-lib.uc').create(io),token=value||'a'.repeat(36);
 if(action==='lock-acquire'){if(!locks.acquire(owner,token))process.exit(1);console.log(token);}
 else if(action==='lock-release'){if(!locks.release({owner,token}))process.exit(1);}
 else if(action==='lock-inherited'){if(!locks.inherited(owner))process.exit(1);}
 else process.exit(2);
 process.exit(0);
}
if(process.argv[2]==='--process') {
 const [root,action,pid]=process.argv.slice(3);
 function identity(id) {
  try {const p=processLib.parse(fs.readFileSync(path.join(root,id,'stat'),'utf8'));
   const role=processLib.role(fs.readFileSync(path.join(root,id,'cmdline'),'utf8'));
   return p && p.state!=='Z' && role ? role+':'+p.start : null;
  }catch{return null;}
 }
 if(action==='process-identity') {const v=identity(pid);if(!v)process.exit(1);console.log(v);}
 else for(const id of fs.readdirSync(root)){const v=identity(id);if(v)console.log(id+':'+v);}
 process.exit(0);
}
const record='42 (strange ) worker (x)) S 1 42 42 '+Array(15).fill('0').join(' ')+' 12345';
assert.deepEqual(processLib.parse(record),{pid:'42',state:'S',group:'42',session:'42',start:'12345'});
assert.deepEqual(processLib.parse(record+'\n'),processLib.parse(record),'real /proc records end with a newline');
assert.equal(processLib.parse('42 (broken) S 1'),null);
assert.equal(processLib.same(processLib.parse(record),processLib.parse(record.replace('12345','12346'))),false);
const cmd='/usr/sbin/hostapd\0/tmp/cm2012-wifi/hostapd.conf\0';
assert.equal(processLib.role(cmd),'host');
assert.equal(processLib.role(cmd+'extra\0'),null);
assert.equal(processLib.role(cmd.replace('/tmp/cm2012-wifi','/etc/foreign')),null);
assert.equal(processLib.role('/bin/sh\0/usr/libexec/cm2012-wifi\0run\0'),'worker');
const state=production('cm2012-state-lib.uc'), base='/tmp/cm2012-wifi/apply.lock';
const updaterSource=fs.readFileSync(path.join(__dirname,'../../tools/cm2012/device/network-update.uc'),'utf8');
const {translate,builtins}=require('./ucode-loader.cjs');
const updaterFactory=new Function(...Object.keys(builtins),translate(updaterSource.slice(updaterSource.indexOf('function valid('),updaterSource.indexOf('const writer=writer_factory(')))+';return writer_factory;')(...Object.values(builtins));
for(const factory of [state.create,updaterFactory]) {
const files=new Map(), dirs=new Set(['/tmp/cm2012-wifi']);
const io={read:p=>files.get(p)??null,write:(p,v)=>files.set(p,v),
 mkdir:p=>{if(dirs.has(p))return false;dirs.add(p);return true},
 list:p=>[...files.keys()].filter(n=>n.startsWith(p+'/')).map(n=>n.slice(p.length+1)),
 unlink:p=>files.delete(p),rmdir:p=>{if(io.list(p).length)return false;return dirs.delete(p)}};
const locks=factory(io), token='a'.repeat(36), other='b'.repeat(36);
const held=locks.acquire('update',token);
assert.ok(held);
assert.equal(locks.acquire('proxy',other),null);
assert.equal(locks.inherited(token),true);
assert.equal(locks.delegated(token),true);
assert.equal(locks.delegated(other),false);
assert.equal(locks.inherited(other),false);
assert.equal(locks.inherited(''),false);
assert.equal(locks.release({owner:'update',token:other}),false);
assert.ok(dirs.has(base));
assert.equal(locks.release(held),true);
assert.equal(locks.release(held),false);
dirs.add(base);files.set(base+'/proxy-owner',token);
assert.equal(locks.acquire('proxy',token),null);
assert.equal(locks.release({owner:'proxy',token}),false);
assert.ok(files.has(base+'/proxy-owner'),'legacy locks are never reclaimed implicitly');
dirs.delete(base);files.clear();
io.write=()=>{throw Error('disk full')};
assert.throws(()=>locks.acquire('proxy',token),/disk full/);
assert.equal(dirs.has(base),false,'failed new lock publication must not leak an empty lock');
}
let old='previous', closed=false, removed=false;
assert.throws(()=>state.atomic_write({open:()=>({write:()=>1,close:()=>{closed=true;return true}}),
 chmod:()=>true,rename:()=>{old='corrupt';return true},unlink:()=>{removed=true}},'/status','replacement'),/Atomic write/);
assert.equal(old,'previous');assert.equal(closed,true);assert.equal(removed,true);
for(const busy of [false,true]) {
 const events=[],runtime=require('./device-state-io.cjs').stateIO();
 const globals={...runtime,ARGV:['remote-drain'],
  open:()=>({lock:mode=>{events.push('lock:'+mode);return mode==='u'||(!busy&&mode==='xn')},close:()=>{events.push('close');return true}}),
  system:()=>{events.push('drain');return 0},exit:code=>{throw {code}}};
 try{require('./ucode-loader.cjs').createLoader(globals)('/usr/libexec/cm2012-runtime.uc');}
 catch(error){assert.equal(error.code,0,error.message);}
 assert.deepEqual(events,busy?['lock:xn','close']:['lock:xn','drain','lock:u','close']);
}
console.log('RUNTIME_PROCESS_AND_LOCK_CONTRACT_OK');
