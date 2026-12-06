// Native ARM/ucode and UCI contract checks in an isolated /tmp directory.
'use strict';
import { cursor } from 'uci';
import { readfile } from 'fs';
let root = ARGV[0];
if (!match(root,/^\/tmp\/cm2012-build-[a-z0-9]+(\/[a-z0-9-]+)?$/)) die('Isolated test directory required');
let lib = loadfile((ARGV[1] || '/usr/libexec') + '/cm2012-network-lib.uc')();
let addresses = loadfile((ARGV[1] || '/usr/libexec') + '/cm2012-ipv4-lib.uc')();
let diff = loadfile((ARGV[1] || '/usr/libexec') + '/cm2012-uci-diff.uc')();
if (addresses.ipv4('192.0.2.1') != 3221225985 || addresses.ipv4('192.00.2.1') != null ||
    addresses.cidr('192.0.2.1/24') != null || addresses.subnet('192.0.2.37/24') != '192.0.2.0/24')
 die('Extracted IPv4 module contract failed');
let anon = {'.anonymous':true,'.type':'rule',target:'ACCEPT'}, ambiguous = false;
try {diff.restore_diff({a:anon,b:anon},{c:anon,d:anon},{});} catch(error) {ambiguous = true;}
if (!ambiguous) die('Extracted UCI diff accepted ambiguous anonymous identity');
let route = {target:'192.168.60.0/24',gateway:'192.168.50.2',interface:'lan',metric:'10',enabled:'1'};
let args = {eth_role:'lan',uplink:'wifi',allow_upstream:'1',routes_json:sprintf('%J',[route]),
 upstream_sources_json:'["192.168.1.0/24"]'};
let cfg = lib.validate(args);
if (cfg.error) die(cfg.error);
let bad = [ {eth_role:'invalid'}, {eth_role:'lan',uplink:'ethernet'}, {routes_json:'{}'}, {ipv6_mode:'proxy'}, {ipv6_mode:''},
 {routes_json:'invalid'}, {upstream_sources_json:'["0.0.0.0/0"]'},
 {routes_json:sprintf('%J',[route,route])} ];
for (let edit in bad) {
 let a = {};
 for (let key, value in args) a[key] = value;
 for (let key, value in edit) a[key] = value;
 if (!lib.validate(a).error) die('Invalid input accepted');
}
let c = cursor(root + '/config',root + '/saved');
let result = lib.configure(c,cfg);
if (result.error) die(result.error);
if (!c.commit('network') || !c.commit('firewall') || !c.commit('cm2012')) die('Isolated commit failed');
c = cursor(root + '/config',root + '/saved');
if (c.get('network','lan','device') != 'br-lan' || c.get('network','wan','device')) die('LAN ownership failed');
if (c.get('network','user_route','target') != '10.23.0.0/16') die('User route lost');
if (length(lib.routes(c)) != 1) die('Managed route missing');
let table = 'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n' +
 'br-lan\t003CA8C0\t0232A8C0\t0003\t0\t0\t10\t00FFFFFF\t0\t0\t0\n';
if (!lib.installed(route,'br-lan',table)) die('Kernel route matching failed');
args.eth_role = 'wan'; args.routes_json = '[]'; args.allow_upstream = '0';
result = lib.configure(c,lib.validate(args));
if (result.error) die(result.error);
if (c.get('network','lan','device') != 'ap0' || c.get('network','wan','device') != 'eth0') die('WAN ownership failed');
if (length(lib.routes(c)) != 0) die('Managed route not removed');
let before={lan:{'.type':'interface',device:'ap0'}};
let applied={lan:{'.type':'interface',device:'br-lan'},owned:{'.type':'route',target:'192.0.2.0/24'}};
let current={lan:{'.type':'interface',device:'br-lan'},owned:{'.type':'route',target:'192.0.2.0/24'},
 user:{'.type':'route',target:'10.23.0.0/16'}};
let changes=lib.restore_diff(before,applied,current);
if (length(changes)!=2 || changes[0].option!='device' || changes[0].value!='ap0' || !changes[1].remove)
 die('Three-way rollback did not preserve foreign changes');
let all={};c.foreach('network',null,function(s){all[s['.name']]=s;});
if (!all.lan || !all.user_route) die('UCI all-section enumeration failed');
args.ipv6_mode = 'uplink';
let dhcp_before = readfile(root + '/config/dhcp');
result = lib.configure(c,lib.validate(args));
if (result.error) die(result.error);
if (!c.commit('network') || !c.commit('firewall') || !c.commit('cm2012')) die('IPv6 test commit failed');
c = cursor(root + '/config',root + '/saved');
if (c.get('network','wwan6','device') != '@wwan' || c.get('network','wwan6','delegate') != '0' ||
    c.get('network','wwan6','auto') != '0' || lib.ipv6_mode(c) != 'uplink') die('WAN6 configuration missing');
let forwards = 0;
c.foreach('firewall','forwarding',function(s) {
 if (s.src == 'lan' && s.dest == 'wan' && s.family == 'ipv4') forwards++;
});
if (forwards != 1 || readfile(root + '/config/dhcp') != dhcp_before) die('IPv6 migration changed DHCP or left dual-stack forwarding');
let selection = lib.ipv6_selection('uplink','wifi','wan');
selection.owned = true;
let parent = {up:true,l3_device:'wlan0'};
let wan6 = {up:true,l3_device:'wlan0',proto:'dhcpv6','ipv6-address':[{address:'2001:db8::2'}],
 'ipv6-prefix':[{address:'2001:db8:1::',mask:60,preferred:20,valid:40}],route:[{target:'::',mask:0,nexthop:'fe80::1'}]};
let state = lib.ipv6_status(selection,parent,wan6,function(device,address,gateway) {
 return device == 'wlan0' && address == '2001:db8::2' && gateway == 'fe80::1';
});
if (state.state != 'uplink' || state.pd_length != 60) die('IPv6 readiness did not recognize preferred global address and route');
printf('NATIVE_NETWORK_CONTRACT_OK (%d invalid cases)\n',length(bad));

args.eth_role='lan';args.ipv6_mode='direct';
result=lib.configure(c,lib.validate(args));if(result.error) die(result.error);
if(c.get('network','wwan6','delegate')!='1' || c.get('network','lan','ip6assign')!='62' ||
   c.get('dhcp','lan','dhcpv6_pd_min_len')!='64' || c.get('dhcp','lan','ra')!='disabled')
 die('Native direct configuration failed');
let ra_plan=lib.ipv6_ra_plan(c,'server','fe80::1234');
lib.ipv6_ra_apply(c,ra_plan);
if(c.get('dhcp','lan','ra')!='server' || c.get('dhcp','lan','dhcpv6')!='server')
 die('Native RA plan failed');
let direct=lib.ipv6_selection('direct','wifi','lan');direct.owned=true;direct.direct_ready=true;
let upper={up:true,l3_device:'wlan0',proto:'dhcpv6',
 'ipv6-address':[{address:'2001:db8:100::2',preferred:300,valid:600}],
 'ipv6-prefix':[{address:'2001:db8:100:8::',mask:62,class:'wwan6',preferred:300,valid:600,
  assigned:{lan:{address:'2001:db8:100:8::',mask:62}}}],
 route:[{target:'::',mask:0,nexthop:'fe80::1'}]};
let local={up:true,l3_device:'br-lan','ipv6-prefix-assignment':[
 {address:'2001:db8:100:8::',mask:62,preferred:300,valid:600,'local-address':{address:'2001:db8:100:8::1',mask:62}}]};
if(lib.ipv6_status(direct,{up:true,l3_device:'wlan0'},upper,function(){return true;},local).state!='direct')
 die('Native /62 readiness failed');
if(!lib.ipv6_inside('2001:db8:100:8::',62,'2001:0DB8:0100:000a::1') ||
   lib.ipv6_inside('2001:db8:100:8::',62,'2001:db8:100:c::1')) die('Native IPv6 prefix matching failed');
local['ipv6-prefix-assignment'][0].mask=64;
if(lib.ipv6_status(direct,{up:true,l3_device:'wlan0'},upper,function(){return true;},local).state!='waiting_prefix')
 die('Native readiness accepted a /64-only pool');
args.ipv6_mode='uplink';result=lib.configure(c,lib.validate(args));if(result.error)die(result.error);
if(c.get('network','lan','ip6assign')!=null || c.get('dhcp','lan','ra')!='disabled')die('Native direct rollback failed');
args.ipv6_mode='direct';result=lib.configure(c,lib.validate(args));if(result.error)die(result.error);
for(let name in ['cm2012','network','dhcp','firewall'])if(!c.commit(name))die('Direct isolated commit failed');
printf('NATIVE_DIRECT_NETWORK_CONTRACT_OK\n');
