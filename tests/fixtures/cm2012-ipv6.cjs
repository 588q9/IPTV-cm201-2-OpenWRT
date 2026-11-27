// Behavioral checks for the native IPv6 coordinator; no router changes.
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const file=path.join(__dirname,'../../configs/templates/cm2012-ipv6-service.uc');
assert.ok(fs.existsSync(file),'native IPv6 coordinator is required');
const factory=new Function('type','length','json','sprintf','die',fs.readFileSync(file,'utf8'))(
 v=>Array.isArray(v)?'array':typeof v,v=>v.length,JSON.parse,(f,v)=>JSON.stringify(v),m=>{throw Error(m)});
function setup() {
const calls=[],ctx={mode:'direct',generation:'g',owned:true,proxy:'0',rollback:false,frozen:false,dhcp_running:true,
  prefix:'2001:db8:100:8::/62',token:'t',pending_token:'t'};
 let valid=true,ra='disabled',locked=false,gate=true,ready=null,dhcpGate=false;
 const io={
  calls,ctx,get valid(){return valid},set valid(v){valid=v},get ra(){return ra},get ready(){return ready},get dhcpGate(){return dhcpGate},
  lock:()=>{calls.push('lock');if(locked)return false;locked=true;return true},
  unlock:()=>{locked=false;calls.push('unlock')},context:()=>({...ctx}),
  check:()=>valid,
  gate:on=>{calls.push(on?'gate-on':'gate-off');gate=on;return true},
  server_gate:on=>{calls.push(on?'dhcp-block':'dhcp-open');dhcpGate=on;return true},
  advertise:mode=>{calls.push('ra-'+mode);if(ra===mode)return false;ra=mode;return true},
  reload:()=>{calls.push('reload');return true},
  clear_ready:()=>{ready=null;calls.push('clear')},
  publish:c=>{ready=c;calls.push('ready')},
  blocked:on=>{calls.push(on?'blocked':'unblocked')},
  freeze:()=>{ctx.frozen=true;calls.push('freeze')},thaw:()=>{ctx.frozen=false}
 };
 return {io,svc:factory.create(io)};
}
let passed=0;
function test(name,run) {run();passed++;console.log('PASS',name)}
test('ready direct opens forwarding before advertising and never restarts DHCP',()=>{
 const {io,svc}=setup();assert.equal(svc.resume('g').error,undefined);assert.ok(io.ready);
 assert.ok(io.calls.indexOf('gate-off')<io.calls.indexOf('ra-server'));
 assert.ok(io.calls.indexOf('reload')<io.calls.indexOf('ready'));
 assert.ok(!io.calls.some(v=>/stop|restart/.test(v)));
});
test('missing prefix closes the gate before withdrawing RA',()=>{
 const {io,svc}=setup();svc.resume('g');io.calls.length=0;io.valid=false;svc.resume('g');
 assert.equal(io.ready,null);assert.ok(io.calls.indexOf('gate-on')<io.calls.indexOf('ra-disabled'));
 assert.ok(!io.calls.includes('ra-server'));
});
test('stale generation and busy writer do not mutate the new owner',()=>{
 const {io,svc}=setup();assert.equal(svc.resume('old').stale,true);
 assert.ok(!io.calls.some(v=>v.startsWith('gate-')||v.startsWith('ra-')));
 io.lock=()=>false;assert.equal(svc.resume('g').busy,true);
});
test('rollback or a proxy conflict cannot republish a gateway',()=>{
 for(const kind of ['rollback','proxy','frozen']) {
  const {io,svc}=setup();if(kind==='proxy')io.ctx.proxy='1';else io.ctx[kind]=true;
  svc.resume('g');assert.equal(io.ready,null);assert.ok(io.calls.includes('gate-on'));
  assert.ok(!io.calls.includes('ra-server'));
 }
});
test('failed forwarding gate does not withdraw before packet protection exists',()=>{
 const {io,svc}=setup();io.valid=false;io.gate=()=>false;
 assert.ok(svc.resume('g').error);assert.ok(!io.calls.includes('ra-disabled'));
});
test('failed announcement publication reinstalls the forward block',()=>{
 const {io,svc}=setup();io.advertise=()=>{throw Error('UCI failed')};
 assert.ok(svc.resume('g').error);assert.equal(io.ready,null);assert.ok(io.calls.includes('gate-on'));
});
test('repeated readiness keeps IA_PD service and avoids a reload storm',()=>{
 const {io,svc}=setup();svc.resume('g');svc.resume('g');
 assert.equal(io.calls.filter(v=>v==='reload').length,1);
});
test('freeze holds the writer while revoking and prevents resume',()=>{
 const {io,svc}=setup();svc.resume('g');svc.freeze();io.calls.length=0;svc.resume('g');
 assert.equal(io.ready,null);assert.ok(!io.calls.includes('ra-server'));
});
test('a completed rollback can thaw without reopening its forwarding gate',()=>{
 const {io,svc}=setup();io.ctx.rollback=true;io.ctx.frozen=true;
 assert.equal(svc.thaw().blocked,true);assert.equal(io.ctx.frozen,true);
 io.ctx.finishing=true;assert.equal(svc.thaw().error,undefined);
 assert.equal(io.ctx.frozen,false);assert.ok(!io.calls.includes('gate-off'));
});
test('cold boot recovery withdraws persistent RA without starting services or a kernel gate',()=>{
 const {io,svc}=setup();svc.resume('g');io.calls.length=0;
 io.ctx.offline=true;io.ctx.dhcp_running=false;io.ctx.pending_token='';
 assert.equal(svc.freeze().error,undefined);
 assert.ok(io.calls.includes('ra-disabled'));
 assert.ok(!io.calls.includes('gate-on'));assert.ok(!io.calls.includes('reload'));
});
test('a firewall mutation barrier prevents the polling coordinator from reopening',()=>{
 const {io,svc}=setup();svc.resume('g');io.calls.length=0;io.ctx.firewall_busy=true;
 svc.resume('g');assert.equal(io.ready,null);
 assert.ok(!io.calls.includes('gate-off'));assert.ok(!io.calls.includes('ra-server'));
 io.ctx.firewall_busy=false;assert.equal(svc.resume('g').state,'direct');
});
test('startup blocks DHCPv6 until the real pool and daemon refresh are ready',()=>{
 const {io,svc}=setup();io.valid=false;
 svc.pause(null,true);assert.equal(io.dhcpGate,true,'empty-prefix replies must not reach try-mode clients');
 assert.ok(io.calls.indexOf('gate-on')<io.calls.indexOf('dhcp-block'));
 assert.ok(io.calls.indexOf('dhcp-block')<io.calls.indexOf('reload'));
 io.calls.length=0;io.valid=true;svc.resume('g');
 assert.ok(io.ready);assert.equal(io.dhcpGate,false);
 assert.ok(io.calls.indexOf('reload')<io.calls.indexOf('dhcp-open'));
 assert.ok(io.calls.indexOf('dhcp-open')<io.calls.indexOf('ready'));
});
test('failure to release the DHCPv6 gate never publishes a ready native service',()=>{
 const {io,svc}=setup();io.server_gate=on=>on;
 assert.ok(svc.resume('g').error);assert.equal(io.ready,null);
 assert.ok(io.calls.includes('gate-on'));
});
console.log('IPV6_COORDINATOR_CASES',passed);
