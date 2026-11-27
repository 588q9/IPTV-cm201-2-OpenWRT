'use strict';
// Run native adapter functions with OS boundaries replaced, preserving their logic.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const source=fs.readFileSync(path.join(__dirname,'../../configs/templates/cm2012-ipv6.uc'),'utf8');
function fn(name,env) {
 const start=source.indexOf('function '+name+'(');assert.ok(start>=0,name+' required');
 let text=source.slice(start,source.indexOf('\n}',start)+2);
 text=text.replaceAll("for (let line in split(listeners,'\\n'))", "for (let line of split(listeners,'\\n'))");
 text=text.replaceAll("for (let device in ['all',selected.lan_device,selected.device])", "for (let device of ['all',selected.lan_device,selected.device])");
 text=text.replaceAll("for (let name in lsdir(state) || [])", "for (let name of lsdir(state) || [])");
 text=text.replaceAll("for (let path in paths(ctx,true))", "for (let path of paths(ctx,true))");
 text=text.replaceAll("for (let device in ['ap0','br-lan'])", "for (let device of ['ap0','br-lan'])");
 text=text.replaceAll("for (let arg in args)", "for (let arg of args)");
 text=text.replaceAll("for (let arg in dhcp_rule(device))", "for (let arg of dhcp_rule(device))");
 return new Function(...Object.keys(env),text+'; return '+name)(...Object.values(env));
}
const token='12345678-1234-1234-1234-123456789abc';
function advertise(mode,ctx) {
 const records=[],config={};
 const lib={ipv6_ra_plan:()=>({changed:true,before:{ra:'server'},after:{ra:mode}}),
  ipv6_ra_apply:(c,p)=>{config.ra=p.after.ra}};
 const c={load:()=>true,commit:()=>true};
 const call=fn('advertise',{cursor:()=>c,current:null,lib,journal:'journal',
  lstat:()=>true,match:(v,r)=>v.match(r),sha256:()=> 'applied',readfile:()=> 'applied config',
  write:(p,v)=>records.push(JSON.parse(v)),sprintf:(f,v)=>JSON.stringify(v),
  chmod:()=>true,die:m=>{throw Error(m)}});
 call(mode,{token,pending_token:token,generation:'applied',...ctx});return {records,config};
}
for(const ctx of [{pending_token:''},{generation:'restored-before',pending_token:''}]) {
 const result=advertise('disabled',ctx);
 assert.equal(result.config.ra,'disabled');assert.equal(result.records[0].generation,'applied');
 assert.throws(()=>advertise('server',ctx));
}
console.log('NATIVE_RECOVERY_OWNERSHIP_OK');
function readiness({port=53,missing='',forwarding='1',route=true}={}) {
 const c={get:(p,s,k)=>({delegate:'1',device:'@wwan',auto:'0'}[k])};
 const pool={address:'2001:db8:1:8::','local-address':{address:'2001:db8:1:8::1'}};
 const ctx={owned:true,proxy:'0',selection:{owned:true,child:'wwan6',parent:'wwan',device:'wlan0',lan_device:'br-lan'},
  child:{route:[{target:'::',mask:0,nexthop:'fe80::1'}]},zone:'wan'};
 const call=fn('check',{current:c,lib:{ipv6_status:()=>({state:'direct'}),ipv6_pool:()=>pool},
  routed:()=>route,kernel_address:()=>true,match:(v,r)=>v.match(r),
  trim:s=>s.trim(),readfile:()=>forwarding,run:a=>!a.join(' ').includes(missing||'NEVER'),
  capture:a=>a[0]==='netstat'?`tcp6 0 0 fe80::1234:${port} :::* LISTEN\nudp6 0 0 fe80::1234:${port} :::*`:
   a[0]==='ip'&&a.includes('route')?(route?'2000::1 from 2001:db8:1:8::1 via fe80::1 dev wlan0':'unreachable'):
   '1: br-lan inet6 fe80::1234/64 scope link',split:(s,d)=>s.split(d),index:(s,v)=>s.indexOf(v)});
 return call(ctx);
}
assert.equal(readiness(),true);
let failures=0;
for(const options of [{port:5353},{port:5300},{missing:'FORWARD -i br-lan'},
 {missing:'zone_wan_dest_ACCEPT -o wlan0'},{forwarding:'0'},{route:false}]) {
 try {assert.equal(readiness(options),false,JSON.stringify(options));}
 catch(error) {failures++;console.error(error.message);}
}
try {
 for(const code of [0,1,256,2,512]) {
  const opened=fn('forwarding_open',{paths:()=>[['br-lan','wlan0']],status:()=>code});
  assert.equal(opened({}),code===1||code===256,'gate readback status '+code);
 }
}
catch(error) {failures++;console.error(error.message);}
assert.equal(failures,0);
console.log('NATIVE_FORWARDING_READINESS_OK');
const proc=(state,start)=>'7 (fw3) '+[state,...Array(18).fill('0'),start].join(' ');
for(const live of ['',proc('S','99'),proc('Z','42'),proc('S','42')]) {
 const busy=fn('firewall_busy',{state:'state',lsdir:()=>['ipv6.firewall.7'],
  match:(v,r)=>v.match(r),trim:s=>s.trim(),split:(s,d)=>s.split(d),replace:(s,r,t)=>s.replace(r,t),
  readfile:p=>p.startsWith('/proc/')?live:'42'});
 assert.equal(busy(),live.includes(' S ')&&live.endsWith('42'));
}
console.log('NATIVE_FIREWALL_OWNER_OK');
{
 const rules=new Set(['foreign-rule']),files=new Set(),mutations=[];
 const dhcp_rule=fn('dhcp_rule',{});
 const env={state:'state',dhcp_rule,lstat:p=>files.has(p),write:p=>files.add(p),remove:p=>files.delete(p),
  push:(a,v)=>a.push(v),status:a=>rules.has(a.slice(4).join(' '))?0:256,
  run:a=>{const key=a.slice(4).join(' ');mutations.push(a[3]);
   if(a[3]==='-I')rules.add(key);else if(a[3]==='-D')rules.delete(key);return rules.has(key)===(a[3]!=='-D')}
 };
 const gate=fn('server_gate',env),opened=fn('server_open',env);
 assert.equal(gate(true,{mode:'off',owned:false}),true);assert.equal(mutations.length,0);
 assert.equal(gate(true,{mode:'direct',owned:true}),true);assert.equal(opened(),false);
 assert.equal(mutations.filter(v=>v==='-I').length,2);
 gate(true,{mode:'direct',owned:true});assert.equal(mutations.filter(v=>v==='-I').length,2);
 assert.equal(gate(false,{mode:'off',owned:false}),true);assert.equal(opened(),true);
 assert.deepEqual([...rules],['foreign-rule']);assert.equal(files.size,0);
}
console.log('NATIVE_DHCP_GATE_OWNERSHIP_OK');
