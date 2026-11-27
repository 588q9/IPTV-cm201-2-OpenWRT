// Filesystem boundary for RPC fixtures; lock behavior stays in production ucode.
const {createLoader,builtins}=require('./ucode-loader.cjs');
function stateIO(fail={}) {
 const files=new Map(), dirs=new Set();
 const io={
  readfile:p=>p==='/proc/sys/kernel/random/uuid'?'12345678-1234-1234-1234-123456789abc':files.get(p)??null,
  mkdir:p=>{if(dirs.has(p)||(fail.lock&&p.endsWith('apply.lock')))return false;dirs.add(p);return true},
  rmdir:p=>{if([...files.keys()].some(n=>n.startsWith(p+'/')))return false;return dirs.delete(p)},
  lsdir:p=>fail.proxy_pending&&p==='/etc/cm2012-proxy-transaction'?['prepared']:
   dirs.has(p)?[...files.keys()].filter(n=>n.startsWith(p+'/')).map(n=>n.slice(p.length+1)):null,
  open:p=>({write:v=>{files.set(p,v);return v.length},close:()=>true}),chmod:()=>true,
  rename:(a,b)=>{if(!files.has(a))return false;files.set(b,files.get(a));files.delete(a);return true},
  unlink:p=>files.delete(p)
 };
 return {...builtins,...io,files,dirs,load:createLoader()};
}
module.exports={stateIO};
