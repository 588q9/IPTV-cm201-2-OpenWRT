'use strict';
// Shared in-memory OS boundaries; policy, locks and service modules are production code.
const load=require('./ucode-loader.cjs').createLoader();
const lib=load('/usr/libexec/cm2012-proxy-lib.uc');
const factory=load('/usr/libexec/cm2012-proxy-service.uc');
const env={lan_device:'br-lan',lan_ip:'192.168.50.1',lan_cidr:'192.168.50.0/24',
 bootstrap:['192.168.1.1'],management:['198.51.100.0/24'],secret:'a'.repeat(64)};
const subscription={proxies:[{name:'sample',type:'ss',server:'example.test',port:443,cipher:'aes-128-gcm',password:'private'}],
 'proxy-groups':[{name:'Chosen',type:'select',proxies:['sample']}],rules:['DOMAIN,example.com,Chosen'],
 tun:{'auto-route':true},dns:{listen:'0.0.0.0:53'},'external-controller':'0.0.0.0:9999',secret:'remote',
 script:{code:'malicious'},'external-ui':'/etc'};
const rules='0: from all lookup local\n5210: from all fwmark 0x80000/0xff0000 lookup main\n5270: from all lookup 52\n32766: from all lookup main\n32767: from all lookup default\n';
function os(){const files={'/etc/config/cm2012_proxy':'old-uci'},dirs=new Set(),settings={enabled:'0',revision:'0',subscription_url:'https://example.test/sub'},commands=[];let firewall={foreign:{name:'user'}},healthy=true;
 const io={files,dirs,settings,commands,get healthy(){return healthy},set healthy(v){healthy=v},now:()=>10,uuid:()=> 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
 exists:p=>Object.hasOwn(files,p)||dirs.has(p),read:p=>files[p]??null,write:(p,v)=>{files[p]=v},remove:p=>{delete files[p]},
 mkdir:p=>{if(dirs.has(p))return false;dirs.add(p);return true},remove_tree:p=>{for(const k of Object.keys(files))if(k.startsWith(p+'/'))delete files[k];dirs.delete(p)},
 copy:(a,b)=>{if(!Object.hasOwn(files,a))return false;files[b]=files[a];return true},sync:()=>true,
 config:()=>({...settings}),save:c=>{Object.assign(settings,c);files['/etc/config/cm2012_proxy']=JSON.stringify(settings)},reload:()=>{},
 restore_config:()=>{Object.assign(settings,{enabled:'0',revision:'0'});return true},
 decision_lock:()=>true,decision_unlock:()=>{},spawn:()=>true,stop_worker:()=>true,ensure_guard:()=>true,env:()=>({...env}),secret:()=>env.secret,fetch:()=>subscription,
 test:()=>true,run:a=>{commands.push(a);return true},capture:a=>a.includes('rule')?rules:'',
 firewall:w=>{for(const [k,v] of Object.entries(firewall))if(v.cm2012_proxy==='1')delete firewall[k];Object.assign(firewall,w)},
 get fw(){return firewall},health:()=>healthy,version:()=> 'v1.19.32'};
 const locks=load('/usr/libexec/cm2012-state-lib.uc').create({read:io.read,write:io.write,mkdir:io.mkdir,
  list:p=>[...new Set(Object.keys(files).filter(k=>k.startsWith(p+'/')).map(k=>k.slice(p.length+1).split('/')[0]))],
  unlink:p=>{delete files[p];return true;},rmdir:p=>dirs.delete(p)});
 io.writer_acquire=token=>locks.acquire('proxy',token||io.uuid());io.writer_release=handle=>locks.release(handle);io.writer_owned=token=>locks.held_by('proxy',token);
 return io;
}
module.exports={lib,factory,env,subscription,rules,os};
if(require.main===module && process.argv[2]==='--disabled-reconcile') {
 const io=os(),target=process.argv[3],fs=require('node:fs');
 io.run=args=>{if(args[0]==='/sbin/fw3'&&args[1]==='reload')fs.appendFileSync(target,'withdrawn\n');return true};
 const result=factory.create(io,lib).reconcile();
 if(result.error)throw Error(result.error);
}
