// Exercise the production ucode validation/rendering with a UCI boundary double.
// Native ARM/ucode tests run the same vectors before deployment.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const lib = require('./ucode-loader.cjs').createLoader()('/usr/libexec/cm2012-network-lib.uc');
function args(edits={}) { return {eth_role:'lan',uplink:'wifi',allow_upstream:'0',
 routes_json:'[]',upstream_sources_json:'[]',...edits}; }
const route={target:'192.168.60.0/24',gateway:'192.168.50.2',interface:'lan',metric:'10',enabled:'1'};
assert.equal(lib.validate(args()).error,undefined);
assert.equal(lib.validate(args({eth_role:'wan',uplink:'ethernet'})).error,undefined);
for (const edit of [{eth_role:'evil'},{eth_role:'lan',uplink:'ethernet'},
 {routes_json:'not json'},{routes_json:'{}'},{allow_upstream:'1'},
 {upstream_sources_json:'["0.0.0.0/0"]'},
 ...[{target:'0.0.0.0/0'},{target:'192.168.60.1/24'},{gateway:'1;reboot'},
 {interface:'eth0'},{metric:'-1'},{enabled:'yes'},{target:'192.168.60.0/33'},
 {gateway:'256.1.1.1'}].map(v=>({routes_json:JSON.stringify([{...route,...v}])})),
 {routes_json:JSON.stringify([route,route])}])
 assert.ok(lib.validate(args(edit)).error, JSON.stringify(edit));
assert.equal(lib.validate(args({routes_json:JSON.stringify([route])})).error,undefined);
const table='Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n'+
 'br-lan\t003CA8C0\t0232A8C0\t0003\t0\t0\t10\t00FFFFFF\t0\t0\t0\n';
assert.equal(lib.installed(route,'br-lan',table),true);
assert.equal(lib.installed({...route,gateway:'192.168.50.3'},'br-lan',table),false);
assert.equal(lib.installed(route,'ap0',table),false);
function cursor() {
 const db={network:{lan:{'.type':'interface',device:'ap0',ipaddr:'192.168.50.1',netmask:'255.255.255.0'},
 wan:{'.type':'interface',device:'eth0',proto:'dhcp'},
 foreign:{'.type':'route',target:'10.23.0.0/16',gateway:'192.168.50.3',interface:'lan'}},
 dhcp:{lan:{'.type':'dhcp'}},firewall:{upper:{'.type':'zone',name:'wan',network:['wwan'],masq:'1',masq_dest:['!10.0.0.0/8']},
 foreign:{'.type':'rule',name:'user-rule'}},cm2012:{settings:{'.type':'settings'}}};
 return {db,load(p){return !!db[p]},get(p,s,o){return o===undefined?db[p]?.[s]?.['.type']:db[p]?.[s]?.[o]},set(p,s,o,v){
  db[p]??={};db[p][s]??={};if(v===undefined)db[p][s]['.type']=o;else db[p][s][o]=v;return true;
 },delete(p,s,o){if(o)delete db[p]?.[s]?.[o];else delete db[p]?.[s];return true},
 foreach(p,t,f){for(const [n,s] of Object.entries(db[p]||{}))if(t===null||s['.type']===t)f({...s,'.name':n})}};
}
const c=cursor();
let cfg=lib.validate(args({routes_json:JSON.stringify([route]),allow_upstream:'1',upstream_sources_json:'["192.168.1.0/24"]'}));
lib.configure(c,cfg);
assert.equal(c.db.network.lan.device,'br-lan');
assert.equal(c.db.network.wan.device,undefined);
assert.deepEqual(c.db.network.cm2012_bridge.ports,['eth0','ap0']);
assert.equal(c.db.network.foreign.target,'10.23.0.0/16');
assert.equal(c.db.network.cm2012_route_0.target,'192.168.60.0/24');
assert.equal(c.db.firewall.foreign.name,'user-rule');
assert.deepEqual(c.db.firewall.upper.masq_dest,['!10.0.0.0/8','!192.168.1.0/24']);
const rules=Object.values(c.db.firewall).filter(s=>s['.type']==='rule'&&s.cm2012==='1');
assert.deepEqual(rules.map(r=>r.dest_ip).sort(),['192.168.50.0/24','192.168.60.0/24']);
assert.ok(rules.every(r=>r.src==='wan'&&r.dest==='lan'&&r.src_ip==='192.168.1.0/24'));
lib.configure(c,lib.validate(args({eth_role:'wan',routes_json:'[]'})));
assert.equal(c.db.network.lan.device,'ap0');
assert.equal(c.db.network.wan.device,'eth0');
assert.equal(c.db.network.cm2012_route_0,undefined);
assert.deepEqual(c.db.firewall.upper.masq_dest,['!10.0.0.0/8']);
assert.equal(c.db.network.foreign.target,'10.23.0.0/16');
const before={lan:{'.type':'interface',device:'ap0'},user:{'.type':'route',target:'10.0.0.0/8'}};
const applied={...before,lan:{'.type':'interface',device:'br-lan'},owned:{'.type':'route',target:'192.168.60.0/24'}};
const current={...applied,new_user:{'.type':'route',target:'172.16.0.0/16'}};
assert.deepEqual(lib.restore_diff(before,applied,current),[
 {section:'lan',option:'device',value:'ap0'}, {section:'owned',remove:true}]);
assert.deepEqual(lib.restore_diff({z:{masq_dest:['!10.0.0.0/8']}},
 {z:{masq_dest:['!10.0.0.0/8','!192.168.1.0/24']}},
 {z:{masq_dest:['!10.0.0.0/8','!192.168.1.0/24','!172.16.0.0/12']}}),
 [{section:'z',option:'masq_dest',value:['!10.0.0.0/8','!172.16.0.0/12']}]);
assert.equal(lib.section_key({'.type':'zone','.name':'cfg111',name:'wan'}),
 lib.section_key({'.type':'zone','.name':'cfg222',name:'renamed',cm2012_zone_id:'wan'}));
console.log('NETWORK_VALIDATION_AND_RENDERING_OK');

// Fail independently so the red run identifies every broken contract.
const failures=[];
function regression(name,run) { try {run();console.log('PASS '+name)} catch(e) {failures.push(name);console.error('FAIL '+name+': '+e.message)} }
regression('concurrently edited transaction-added section remains whole',()=>{
 const added={owned:{'.type':'route',target:'192.0.2.0/24',interface:'lan',metric:'10',cm2012:'1'}};
 assert.deepEqual(lib.restore_diff({},added,{owned:{...added.owned,metric:'20'}}),[]);
});
regression('concurrent deletion of an edited section remains deleted',()=>{
 const before={wan:{'.type':'interface',device:'eth0',proto:'dhcp'}};
 const applied={wan:{'.type':'interface',proto:'dhcp'}};
 assert.deepEqual(lib.restore_diff(before,applied,{}),[]);
 // A section deleted by the transaction itself still needs restoration.
 assert.deepEqual(lib.restore_diff(before,{},{}),[
  {section:'wan',option:'.type',value:'interface'},
  {section:'wan',option:'device',value:'eth0'},
  {section:'wan',option:'proto',value:'dhcp'}]);
});
regression('untouched anonymous route and rule survive identity renumbering',()=>{
 for(const kind of ['route','rule']) {
  const old={'.name':'cfg01a','.anonymous':true,'.type':kind,target:'10.0.0.0/8'};
  const next={...old,'.name':'cfg02b','.index':2};
  assert.deepEqual(lib.restore_diff({cfg01a:old},{cfg02b:next},{cfg02b:{...next,target:'10.1.0.0/16'}}),[]);
 }
});
regression('ambiguous anonymous identities fail closed',()=>{
 const a={'.name':'cfg01a','.anonymous':true,'.type':'route',target:'10.0.0.0/8'};
 assert.throws(()=>lib.restore_diff({cfg01a:a},{cfg02b:{...a,'.name':'cfg02b'},cfg03c:{...a,'.name':'cfg03c'}},{}));
});
regression('managed route and rule names survive repeated configuration',()=>{
 const c=cursor();assert.equal(lib.configure(c,cfg).error,undefined);
 const original=c.delete;let deleted=[];c.delete=(p,s,o)=>{if(!o)deleted.push(s);return original(p,s,o)};
 assert.equal(lib.configure(c,cfg).error,undefined);
 assert.deepEqual(deleted,[]);
});
regression('every required UCI mutation failure rejects configuration',()=>{
 const probe=cursor();let operations=0;
 for(const method of ['set','delete']) {const base=probe[method];probe[method]=(...a)=>{operations++;return base(...a)}}
 lib.configure(probe,cfg);
 for(let failure=1;failure<=operations;failure++) {
  const c=cursor();let at=0;
  for(const method of ['set','delete']) {const base=c[method];c[method]=(...a)=>++at===failure?false:base(...a)}
  assert.ok(lib.configure(c,cfg).error,'mutation '+failure+' accepted');
 }
});
regression('unreadable configuration rejects rendering',()=>{
 for(const config of ['cm2012','network','firewall']) {
  const c=cursor();c.load=p=>p!==config;assert.ok(lib.configure(c,cfg).error,config+' load accepted');
 }
});
const rpcSource=fs.readFileSync(path.join(__dirname,'../../configs/templates/cm2012-rpc.uc'),'utf8')
 .replace(/^import .*;$/gm,'').replace(/0([67]00)/g,'0o$1').replace(/for \(let (\w+) in /g,'for (let $1 of ')
 .replace(/a\.channel in channels/g,'channels.includes(a.channel)')
 .replace(/a\.enabled in \['0','1'\]/g,"['0','1'].includes(a.enabled)")
 .replace(/a\.uplink in \['ethernet','wifi'\]/g,"['ethernet','wifi'].includes(a.uplink)");
function rpcFixture(fail={},c=cursor()) {
 c.db.cm2012.ap={'.type':'ap',key:'password123'};c.db.cm2012.sta={'.type':'sta'};
 const commands=[],lifecycle=[];const base=c.set;c.set=(...a)=>fail.set && a[1]===fail.set ? false : base(...a);
 c.commit=p=>p!==fail.commit;
 const originalLoad=c.load;c.load=p=>p!==fail.load && originalLoad(p);
 const runtime=require('./device-state-io.cjs').stateIO(fail);
 const globals={...runtime,cursor:()=>c,connect:()=>({call:()=>({})}),popen:()=>null,
  loadfile:name=>()=>name.includes('network-lib')?lib:name.includes('wireless-lib')?{}:runtime.load(name),
  system:command=>{commands.push(command);if(command.includes(' snapshot'))lifecycle.push(runtime.dirs.has('/tmp/cm2012-wifi/apply.lock'));return command.includes(' abort')?(fail.abort?1:0):command.includes(' snapshot')?(fail.snapshot?1:0):0}};
 const plugin=new Function(...Object.keys(globals),rpcSource)(...Object.values(globals)).cm2012;
 return {plugin,commands,runtime,lifecycle};
}
const rpcArgs={ssid:'CM2012 test',key:'password123',channel:'153',enabled:'1',uplink:'ethernet',
 upstream_ssid:'',upstream_key:'',eth_role:'wan',allow_upstream:'0',routes_json:'[]',upstream_sources_json:'[]'};
regression('RPC refuses UCI set failures',()=>{
 for(const section of ['ap','sta']) {
  const {plugin}=rpcFixture({set:section});assert.ok(plugin.apply.call({args:rpcArgs}).error,section+' accepted');
 }
});
regression('RPC refuses configuration read failure before preparing transaction',()=>{
 const {plugin,commands}=rpcFixture({load:'cm2012'});assert.ok(plugin.apply.call({args:rpcArgs}).error);
 assert.ok(!commands.some(c=>c.includes(' prepare')));
});
regression('RPC never claims restored when abort failed',()=>{
 for(const fail of [{commit:'network',abort:true},{snapshot:true,abort:true}]) {
  const {plugin}=rpcFixture(fail),result=plugin.apply.call({args:rpcArgs});
  assert.ok(result.error);assert.ok(!/已恢复/.test(result.error),result.error);
  assert.match(result.error,/恢复失败|recovery failed/i);
 }
});
regression('network apply refuses proxy transaction and shared writer lock',()=>{
 for(const fail of [{proxy_pending:true},{lock:true}]) {
  const {plugin,commands}=rpcFixture(fail);
  assert.ok(plugin.apply.call({args:rpcArgs}).error);
  assert.ok(!commands.some(c=>c.includes(' prepare')));
 }
});
function fieldCursor() {
 const c=cursor();
 c.db.network.wwan={'.type':'interface',device:'wlan0',proto:'dhcp',auto:'0'};
 c.db.dhcp.lan={'.type':'dhcp',interface:'lan',ra:'disabled',dhcpv6:'disabled',start:'100',limit:'51'};
 c.db.firewall.trusted={'.type':'zone',name:'trusted',network:'wan',input:'ACCEPT'};
 c.db.firewall.lan={'.type':'zone',name:'lan',network:'lan'};
 c.db.firewall.stock={'.type':'forwarding','.anonymous':true,src:'lan',dest:'wan'};
 return c;
}
regression('legacy clients default to off and preserve an enabled WAN6',()=>{
 const c=fieldCursor(), {plugin}=rpcFixture({},c);
 assert.equal(plugin.status.call().ipv6.mode,'off');
 const request={...rpcArgs,eth_role:'lan',uplink:'wifi',upstream_ssid:'upstream',upstream_key:'secret123'};
 assert.ok(plugin.apply.call({args:{...request,ipv6_mode:'uplink'}}).token);
 // A completed transaction has released pending; retain its committed UCI.
 assert.ok(rpcFixture({},c).plugin.apply.call({args:request}).token);
 assert.equal(c.db.cm2012.settings.ipv6_mode,'uplink');
});
regression('explicit invalid and unsupported IPv6 modes are rejected before backup',()=>{
 for (const ipv6_mode of ['', 'proxy', 'invalid', null]) {
  const {plugin,commands}=rpcFixture({},fieldCursor());
  assert.ok(plugin.apply.call({args:{...rpcArgs,ipv6_mode}}).error, String(ipv6_mode));
  assert.ok(!commands.some(command=>command.includes(' prepare')));
 }
});
regression('uplink migration isolates IPv6 without editing leases and unrelated rules',()=>{
 const c=fieldCursor();
 const before=structuredClone(c.db.dhcp);
 const other={'.type':'rule',name:'user IPv6',src:'lan',dest:'vpn6',family:'ipv6',target:'ACCEPT'};
 c.db.firewall.custom=other;
 c.db.network.wan6={'.type':'interface',proto:'dhcpv6',device:'@wan'};
 assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'uplink'}))).error,undefined);
 assert.equal(c.db.network.wwan6.device,'@wwan');
 assert.equal(c.db.network.wwan6.auto,'0');
 assert.equal(c.db.network.wwan6.delegate,'0');
 assert.equal(c.db.network.wwan6.fakeroutes,'0');
 assert.equal(c.db.network.wan6.cm2012_ipv6,undefined);
 assert.equal(c.db.firewall.stock.family,'ipv4');
 const rules=Object.values(c.db.firewall).filter(s=>s['.type']==='rule'&&s.cm2012_ipv6==='1');
 assert.equal(rules.find(r=>r.dest_port==='546').src_port,'547');
 assert.ok(rules.find(r=>r.proto==='icmp').icmp_type.includes('packet-too-big'));
 assert.equal(rules.at(-1).target,'REJECT');
 assert.ok(rules.every(r=>r.family==='ipv6'&&r.device==='wlan0'));
 assert.deepEqual(c.db.firewall.custom,other);
 assert.deepEqual(c.db.dhcp,before);
 assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'off'}))).error,undefined);
 assert.equal(c.db.firewall.stock.family,'ipv4');
 assert.ok(!Object.values(c.db.firewall).some(s=>s['.type']==='rule'&&s.cm2012_ipv6==='1'));
});
regression('overlapping WAN6, LAN RA, or custom IPv6 forwarding changes no UCI',()=>{
 for (const edit of [
  c=>c.db.network.wwan6={'.type':'interface',proto:'dhcpv6',device:'@wwan'},
  c=>c.db.network.alt6={'.type':'interface',proto:'static',device:'wlan0',ip6addr:'2001:db8::1/64'},
  c=>c.db.dhcp.lan.ra='server',
  c=>c.db.firewall.custom={'.type':'forwarding',src:'lan',dest:'wan',family:'ipv6'},
 ]) {
  const c=fieldCursor();edit(c);const before=structuredClone(c.db);
  assert.ok(lib.configure(c,lib.validate(args({ipv6_mode:'uplink'}))).error);
  assert.deepEqual(c.db,before);
 }
});
regression('rollback matches migrated anonymous forwarding across index changes',()=>{
 const old={'.type':'forwarding','.anonymous':true,'.name':'cfg01','src':'lan','dest':'wan'};
 const next={...old,'.name':'cfg03',family:'ipv4',cm2012_ipv6:'1'};
 assert.equal(lib.section_key(old),lib.section_key(next));
 const key=lib.section_key(old);
 assert.deepEqual(lib.restore_diff({[key]:old},{[key]:next},{[key]:next}),[
  {section:key,option:'family',value:null},{section:key,option:'cm2012_ipv6',value:null}]);
});
regression('uplink status requires a preferred address and an effective route on the active device',()=>{
 const config={mode:'uplink',child:'wwan6',device:'wlan0',owned:true};
 const parent={up:true,l3_device:'wlan0'};
 const wan6={up:true,proto:'dhcpv6',l3_device:'wlan0',route:[{target:'::',mask:0,nexthop:'fe80::1'}],
  'ipv6-address':[{address:'2001:db8:1::2',mask:64,preferred:30,valid:60}],
  'ipv6-prefix':[{address:'2001:db8:2::',mask:60,preferred:0,valid:45},{address:'fc00:1::',mask:56,valid:90}]};
 const route=(device,address,via)=>device==='wlan0'&&address==='2001:db8:1::2'&&via==='fe80::1';
 const observed=lib.ipv6_status(config,parent,wan6,route);
 assert.equal(observed.state,'uplink');
 assert.equal(observed.pd_length,null);
 assert.equal(observed.uplink,'wwan6');
 assert.equal(lib.ipv6_status(config,parent,{...wan6,'ipv6-prefix':[{address:'2001:db8:2::',mask:64,preferred:100}]},route).pd_length,64);
 assert.equal(lib.ipv6_status(config,parent,wan6,()=>false).state,'waiting_uplink');
 assert.equal(lib.ipv6_status(config,parent,{...wan6,l3_device:'eth0'},route).state,'waiting_uplink');
 assert.equal(lib.ipv6_status(config,{...parent,up:false},wan6,route).uplink,'');
 assert.equal(lib.ipv6_status(config,parent,{...wan6,'ipv6-address':[{address:'fd00::2'}]},()=>true).state,'waiting_uplink');
 assert.equal(lib.ipv6_status({...config,blocked:true},parent,wan6,route).state,'blocked');
});
const restoreSource=fs.readFileSync(path.join(__dirname,'../../configs/templates/cm2012-network-restore.uc'),'utf8')
 .replace(/^import .*;$/gm,'').replace(/for \(let (\w+) in /g,'for (let $1 of ');
function restoreFixture(fail,runtime) {
 const cursors={};
 for(const stage of ['before','applied','live']) {
  const c=cursor();for(const config of ['cm2012','network','dhcp','firewall'])c.db[config]={};
  c.db.network.lan={'.type':'interface',device:stage==='before'?'ap0':'br-lan'};
  if(stage!=='before')c.db.network.owned={'.type':'route',target:'192.0.2.0/24'};
  const load=c.load;c.load=p=>!(fail===stage+'-load' && p==='network')&&load(p);
  if(stage==='live') for(const method of ['set','delete','commit']) {
   const base=c[method]||(()=>true);c[method]=(...args)=>fail===method?false:base(...args);
  }
  cursors[stage]=c;
 }
 if(runtime) {
  cursors.before.db.dhcp.lan={'.type':'dhcp',ra:'disabled',dhcpv6:'disabled'};
  cursors.applied.db.dhcp.lan={'.type':'dhcp',ra:'disabled',dhcpv6:'server',cm2012_ipv6_lan:'1',cm2012_ipv6_ra:'disabled'};
  cursors.live.db.dhcp.lan={...cursors.applied.db.dhcp.lan,ra:'server',cm2012_ipv6_ra:'server',dns:['fe80::1234','2001:db8::53'],cm2012_ipv6_dns:'fe80::1234'};
 }
 new Function('ARGV','cursor','loadfile','die','push','readfile','sha256','json','trim',restoreSource)(['journal','config'],
 dir=>cursors[dir==='journal'?'before':dir==='journal/applied'?'applied':'live'],()=>()=>lib,
 message=>{throw Error(message)},(a,v)=>a.push(v),file=>file==='journal/ipv6-runtime.json'?JSON.stringify(runtime):file==='journal/token'?'12345678-1234-1234-1234-123456789abc':file==='journal/applied/cm2012'?'applied config':null,
 value=>require('node:crypto').createHash('sha256').update(value).digest('hex'),JSON.parse,value=>value.trim());
 return cursors.live.db;
}
regression('restore rejects every failed required UCI boundary',()=>{
 for(const fail of ['before-load','applied-load','live-load','set','delete','commit'])
  assert.throws(()=>restoreFixture(fail),undefined,fail+' accepted');
 const restored=restoreFixture(null);assert.equal(restored.network.lan.device,'ap0');
 assert.equal(restored.network.owned,undefined);
});

regression('direct configures a delegated LAN pool without changing IPv4 leases',()=>{
 const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
 const checked=lib.validate(args({ipv6_mode:'direct'}));assert.equal(checked.error,undefined);
 assert.equal(lib.configure(c,checked).error,undefined);
 assert.equal(c.db.network.wwan6.delegate,'1');
 assert.equal(c.db.network.lan.ip6assign,'62');assert.equal(c.db.network.lan.ip6hint,'0');
 assert.deepEqual(c.db.network.lan.ip6class,['wwan6']);
 assert.equal(c.db.dhcp.lan.ra,'disabled','announcements wait for runtime readiness');
 assert.equal(c.db.dhcp.lan.dhcpv6,'server');assert.equal(c.db.dhcp.lan.dhcpv6_pd_min_len,'64');
 assert.equal(c.db.dhcp.lan.ra_default,'0');assert.equal(c.db.dhcp.lan.ra_slaac,'1');
 assert.equal(c.db.dhcp.lan.max_preferred_lifetime,'5m');assert.equal(c.db.dhcp.lan.max_valid_lifetime,'10m');
 assert.equal(c.db.dhcp.lan.ra_mininterval,'20');assert.equal(c.db.dhcp.lan.ra_maxinterval,'60');
 assert.equal(c.db.dhcp.lan.start,'100');assert.equal(c.db.dhcp.lan.limit,'51');
 const forward=Object.values(c.db.firewall).find(v=>v.cm2012_direct6==='1');
 assert.equal(forward.family,'ipv6');assert.equal(forward.src,'lan');assert.equal(forward.dest,'wan');
});
regression('direct reapplies idempotently and restores its LAN fields on uplink and off',()=>{
 for(const next of ['uplink','off']) {
  const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
  const original=structuredClone(c.db.dhcp.lan);
  assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'direct'}))).error,undefined);
  const applied=structuredClone(c.db);
  assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'direct'}))).error,undefined);
  assert.deepEqual(c.db,applied);
  c.db.dhcp.lan.user_note='preserve';
  assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:next}))).error,undefined);
  assert.deepEqual(c.db.dhcp.lan,{...original,user_note:'preserve'});
  assert.equal(c.db.network.lan.ip6assign,undefined);
  assert.ok(!Object.values(c.db.firewall).some(v=>v.cm2012_direct6==='1'));
 }
});
regression('direct rejects active or unreadable proxy configuration before mutation',()=>{
 for(const enabled of ['1',null]) {
  const c=fieldCursor();if(enabled!==null)c.db.cm2012_proxy={settings:{'.type':'settings',enabled}};
  const before=structuredClone(c.db);
  const checked=lib.validate(args({ipv6_mode:'direct'}));assert.equal(checked.error,undefined);
  assert.ok(lib.configure(c,checked).error);assert.deepEqual(c.db,before);
 }
});
regression('direct refuses an unowned LAN allocation or RA configuration',()=>{
 for(const edit of [c=>c.db.network.lan.ip6assign='64',c=>c.db.dhcp.lan.ra='server']) {
  const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};edit(c);
  const before=structuredClone(c.db);
  assert.ok(lib.configure(c,lib.validate(args({ipv6_mode:'direct'}))).error);assert.deepEqual(c.db,before);
 }
});
regression('direct status requires an actual current-class /62 pool and published gate generation',()=>{
 const selection={mode:'direct',parent:'wwan',child:'wwan6',device:'wlan0',lan_device:'br-lan',owned:true,direct_ready:true};
 const parent={up:true,l3_device:'wlan0'};
 const child={up:true,proto:'dhcpv6',l3_device:'wlan0',
  'ipv6-address':[{address:'2001:db8:100::2',mask:64,preferred:300,valid:600}],
  'ipv6-prefix':[{address:'2001:db8:100:8::',mask:62,class:'wwan6',preferred:300,valid:600,
   assigned:{lan:{address:'2001:db8:100:8::',mask:62}}}],
  route:[{target:'::',mask:0,nexthop:'fe80::1'}]};
 const pool={address:'2001:db8:100:8::',mask:62,preferred:300,valid:600,
  'local-address':{address:'2001:db8:100:8::1',mask:62}};
 const lan={up:true,l3_device:'br-lan','ipv6-prefix-assignment':[pool]};
 assert.equal(lib.ipv6_status(selection,parent,child,()=>true,lan).state,'direct');
 for(const edit of [{mask:64},{preferred:0},{address:'2001:db8:200:8::'}, {'local-address':null}]) {
  assert.equal(lib.ipv6_status(selection,parent,child,()=>true,{...lan,'ipv6-prefix-assignment':[{...pool,...edit}]}).state,'waiting_prefix');
 }
 assert.equal(lib.ipv6_status(selection,parent,{...child,'ipv6-prefix':[{...child['ipv6-prefix'][0],class:'wan6'}]},()=>true,lan).state,'waiting_prefix');
 assert.equal(lib.ipv6_status(selection,parent,child,()=>true,{...lan,l3_device:'ap0'}).state,'waiting_prefix');
 assert.equal(lib.ipv6_status({...selection,direct_ready:false},parent,child,()=>true,lan).state,'blocked');
 assert.equal(lib.ipv6_status(selection,parent,child,()=>false,lan).state,'waiting_uplink');
 const expanded={...pool,address:'2001:0DB8:0100:0008:0000:0000:0000:0000'};
 assert.equal(lib.ipv6_status(selection,parent,child,()=>true,{...lan,'ipv6-prefix-assignment':[expanded]}).state,'direct');
});


regression('RPC commits DHCP changes and aborts if the direct DHCP commit fails',()=>{
 const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
 const {plugin,commands}=rpcFixture({commit:'dhcp'},c);
 const result=plugin.apply.call({args:{...rpcArgs,eth_role:'lan',uplink:'wifi',upstream_ssid:'upstream',upstream_key:'secret123',ipv6_mode:'direct'}});
 assert.ok(result.error);assert.ok(commands.some(command=>command.includes(' abort')));
});


regression('runtime RA changes are owned, preserve DNS additions and restore through rollback',()=>{
 const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
 lib.configure(c,lib.validate(args({ipv6_mode:'direct'})));
 assert.equal(typeof lib.ipv6_ra_plan,'function');
 const before=structuredClone(c.db.dhcp.lan);
 const plan=lib.ipv6_ra_plan(c,'server','fe80::1234');
 lib.ipv6_ra_apply(c,plan);
 assert.equal(c.db.dhcp.lan.ra,'server');assert.equal(c.db.dhcp.lan.cm2012_ipv6_ra,'server');
 assert.deepEqual(c.db.dhcp.lan.dns,['fe80::1234']);
 const current={...c.db.dhcp.lan,dns:['fe80::1234','2001:db8::53']};
 const applied=structuredClone(before);
 lib.ipv6_runtime_applied(applied,current,plan);
 const changes=lib.restore_diff({lan:{'.type':'dhcp',ra:'disabled'}},{lan:applied},{lan:current});
 assert.ok(changes.some(v=>v.option==='ra'&&v.value==='disabled'));
 assert.deepEqual(changes.find(v=>v.option==='dns').value,['2001:db8::53']);
 const pause=lib.ipv6_ra_plan(c,'disabled');lib.ipv6_ra_apply(c,pause);
 assert.equal(c.db.dhcp.lan.dhcpv6,'server','RA withdrawal must preserve IA_PD service');
 c.db.dhcp.lan.ra='relay';
 assert.throws(()=>lib.ipv6_ra_plan(c,'server','fe80::1234'));
});
regression('direct to uplink removes only the owned runtime DNS address',()=>{
 const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
 lib.configure(c,lib.validate(args({ipv6_mode:'direct'})));
 assert.equal(typeof lib.ipv6_ra_plan,'function');
 lib.ipv6_ra_apply(c,lib.ipv6_ra_plan(c,'server','fe80::1234'));
 c.db.dhcp.lan.dns.push('2001:db8::53');
 assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'uplink'}))).error,undefined);
 assert.equal(c.db.dhcp.lan.ra,'disabled');assert.deepEqual(c.db.dhcp.lan.dns,['2001:db8::53']);
 assert.equal(c.db.dhcp.lan.cm2012_ipv6_dns,undefined);
});


regression('network writer lock covers render, commits and the applied snapshot',()=>{
 const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
 const {plugin,runtime,lifecycle}=rpcFixture({},c);
 for(const method of ['set','commit']) {
  const original=c[method];c[method]=(...args)=>{assert.ok(runtime.dirs.has('/tmp/cm2012-wifi/apply.lock'),'render and commit must hold writer ownership');return original(...args)};
 }
 assert.ok(plugin.apply.call({args:{...rpcArgs,eth_role:'lan',uplink:'wifi',upstream_ssid:'upstream',upstream_key:'secret123',ipv6_mode:'direct'}}).token);
 assert.deepEqual(lifecycle,[true],'the applied snapshot must still hold writer ownership');
 assert.equal(runtime.dirs.has('/tmp/cm2012-wifi/apply.lock'),false);
});


regression('rollback recognizes only the journal token and generation runtime RA writes',()=>{
 const before={ra:'disabled',cm2012_ipv6_ra:'disabled',dns:null,cm2012_ipv6_dns:null};
 const after={ra:'server',cm2012_ipv6_ra:'server',dns:['fe80::1234'],cm2012_ipv6_dns:'fe80::1234'};
 const record={generation:require('node:crypto').createHash('sha256').update('applied config').digest('hex'),
  token:'12345678-1234-1234-1234-123456789abc',before,after};
 const restored=restoreFixture(null,record);
 assert.equal(restored.dhcp.lan.ra,'disabled');
 assert.deepEqual(restored.dhcp.lan.dns,['2001:db8::53']);
 for(const invalid of [{...record,token:'wrong'},{...record,generation:'wrong'}])
  assert.equal(restoreFixture(null,invalid).dhcp.lan.ra,'server','foreign writes cannot be claimed by a journal');
});

regression('active PD must explicitly assign the exact LAN /62',()=>{
 const s={child:'wwan6',lan_device:'br-lan'};
 const pool={address:'2001:db8:100:8::',mask:62,preferred:300,valid:600,
  'local-address':{address:'2001:db8:100:8::1'}};
 const lan={up:true,l3_device:'br-lan','ipv6-prefix-assignment':[pool]};
 const pd={address:'2001:db8:100::',mask:56,class:'wwan6',preferred:300,valid:600};
 for(const assigned of [undefined,{}, {lan:{address:pool.address,mask:64}},
  {lan:{address:'2001:db8:100:c::',mask:62}}])
  assert.equal(lib.ipv6_pool(s,{'ipv6-prefix':[{...pd,assigned}]},lan),null);
 assert.ok(lib.ipv6_pool(s,{'ipv6-prefix':[{...pd,assigned:{lan:{address:pool.address,mask:62}}}]},lan));
});
regression('direct uplink changes update the owned baseline and restore original LAN',()=>{
 const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
 const original=structuredClone(c.db.network.lan);
 assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'direct'}))).error,undefined);
 assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'direct',eth_role:'wan',uplink:'ethernet'}))).error,undefined);
 assert.deepEqual(c.db.network.lan.ip6class,['wan6']);
 assert.equal(lib.configure(c,lib.validate(args({ipv6_mode:'off'}))).error,undefined);
 assert.equal(c.db.network.lan.ip6class,original.ip6class);
});
regression('reapplying direct refuses changed owned fields before any mutation',()=>{
 for(const edit of [c=>c.db.dhcp.lan.ra='relay',c=>c.db.dhcp.lan.max_valid_lifetime='1h',
  c=>c.db.network.lan.ip6assign='64',c=>c.db.network.lan.ip6class=['foreign']]) {
  const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
  lib.configure(c,lib.validate(args({ipv6_mode:'direct'})));edit(c);
  const before=structuredClone(c.db);
  assert.ok(lib.configure(c,lib.validate(args({ipv6_mode:'direct'}))).error);
  assert.deepEqual(c.db,before);
 }
});
regression('preexisting link-local DNS never becomes project owned, including rotation',()=>{
 for(const rotate of [false,true]) {
  const c=fieldCursor();c.db.cm2012_proxy={settings:{'.type':'settings',enabled:'0'}};
  lib.configure(c,lib.validate(args({ipv6_mode:'direct'})));
  c.db.dhcp.lan.dns=['fe80::9999'];
  if(rotate)lib.ipv6_ra_apply(c,lib.ipv6_ra_plan(c,'server','fe80::1234'));
  lib.ipv6_ra_apply(c,lib.ipv6_ra_plan(c,'server','fe80::9999'));
  assert.equal(c.db.dhcp.lan.cm2012_ipv6_dns,undefined);
  lib.configure(c,lib.validate(args({ipv6_mode:'uplink'})));
  assert.deepEqual(c.db.dhcp.lan.dns,['fe80::9999']);
 }
});
if(failures.length) throw new Error(failures.length+' network regressions failed');
