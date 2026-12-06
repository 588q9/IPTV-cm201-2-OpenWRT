'use strict';
import { readfile, open, mkdir, chmod, rename, unlink, rmdir, lstat, popen, lsdir } from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';
import { sha256 } from 'digest';
const state='/tmp/cm2012-wifi', journal='/etc/cm2012-transaction', lock=state+'/apply.lock';
const lib=loadfile('/usr/libexec/cm2012-network-lib.uc')();
const factory=loadfile('/usr/libexec/cm2012-ipv6-service.uc')();
const state_module=loadfile('/usr/libexec/cm2012-state-lib.uc')();
const process_module=loadfile('/usr/libexec/cm2012-process-lib.uc')();
let current=null, held=null;
function quote(v) {return "'"+replace(''+v,/'/g,"'\\''")+"'";}
function command(args) {let result=[];for (let value in args) push(result,quote(value));return join(' ',result);}
function status(args) {return system(command(args)+' </dev/null >/dev/null 2>&1');}
function run(args) {return status(args)==0;}
function capture(args) {
 let pipe=popen(command(args)+' 2>/dev/null');if (!pipe) die('IPv6 command unavailable');
 let value=pipe.read('all'), result=pipe.close();if (result!=0) die('IPv6 command failed');
 return value || '';
}
function write(path,value) {state_module.atomic_write({open,chmod,rename,unlink},path,value);}
const writer=state_module.create({read:readfile,write,list:lsdir,unlink,rmdir,mkdir:function(p){return mkdir(p,0700);}});
function remove(path) {if (lstat(path) && !unlink(path)) die('IPv6 state removal failed');}
function firewall_busy() {
 for (let name in lsdir(state) || []) {
  let id=match(name,/^ipv6\.firewall\.([1-9][0-9]*)$/);
  if (!id) continue;
  let saved=trim(readfile(state+'/'+name) || ''), live=readfile('/proc/'+id[1]+'/stat') || '';
  // A dead owner cannot leave an endless barrier; compare the process start time as well as PID.
  let fields=split(replace(live,/^.*\) /,''),' ');
  if (saved && fields[0]!='Z' && fields[19]==saved) return true;
 }
 return false;
}
function offline() {
 if (run(['pidof','odhcpd'])) return false;
 for (let device in ['ap0','br-lan']) {
  let value=readfile('/sys/class/net/'+device+'/flags');
  if (value && (int(trim(value),16) & 1)) return false;
 }
 return true;
}
function snapshot() {
 let c=cursor(), b=connect();
 for (let name in ['cm2012','network','dhcp','firewall']) if (!c.load(name)) die('IPv6 configuration unavailable');
 let mode=lib.ipv6_mode(c), selected=lib.ipv6_selection(mode,c.get('cm2012','settings','uplink') || 'ethernet',
  c.get('cm2012','settings','eth_role') || 'wan');
 selected.owned=selected.child && c.get('network',selected.child,'cm2012_ipv6')=='1';
 let ctx={mode,generation:sha256(readfile('/etc/config/cm2012') || ''),selection:selected,
  token:trim(readfile(journal+'/token') || ''),pending_token:trim(readfile(state+'/pending/token') || ''),
  rollback:!!lstat(journal+'/rolling-back'),finishing:!!lstat(journal+'/finishing'),frozen:!!lstat(state+'/ipv6.freeze'),
  owned:c.get('dhcp','lan','cm2012_ipv6_lan')=='1',proxy:'unknown',parent:{},child:{},lan:{},zone:'',
  offline:offline(),dhcp_running:run(['pidof','odhcpd']),firewall_busy:firewall_busy()};
 if (c.load('cm2012_proxy')) ctx.proxy=c.get('cm2012_proxy','settings','enabled') || '0';
 c.foreach('firewall','zone',function(s) {
  let networks=type(s.network)=='array' ? s.network : s.network ? [s.network] : [];
  if (index(networks,selected.parent)>=0) ctx.zone=s.name;
 });
 function iface(name) {try {return b.call('network.interface.'+name,'status',{}) || {};}catch(error){return {};}}
 if (selected.parent) {ctx.parent=iface(selected.parent);ctx.child=iface(selected.child);}
 ctx.lan=iface('lan');current=c;return ctx;
}
function kernel_address(device,address) {
 if (index(['wlan0','eth0','ap0','br-lan'],device)<0 || !match(address,/^[a-f0-9:]+$/i)) return false;
 for (let line in split(capture(['ip','-o','-6','addr','show','dev',device,'scope','global']),'\n')) {
  let found=match(line,/ inet6 ([a-f0-9:]+)\//i);
  if (found && lib.ipv6_inside(found[1],128,address) && !match(line,/ (tentative|deprecated|dadfailed)( |$)/)) return true;
 }
 return false;
}
function routed(device,address,gateway) {
 if (!kernel_address(device,address)) return false;
 let route=capture(['ip','-6','route','get','2000::1','from',address]);
 let found=match(route,/ via ([a-f0-9:]+) +dev ([a-z0-9_-]+)( |\n|$)/i);
 return found && found[1]==gateway && found[2]==device;
}
function paths(ctx,opening) {
 let result=[], allowed=['ap0:eth0','ap0:wlan0','br-lan:wlan0'];
 let previous=split(trim(readfile(state+'/ipv6.forward') || ''),/[ \t]+/);
 if (!opening && length(previous)==2 && index(allowed,previous[0]+':'+previous[1])>=0)
  push(result,previous);
 let chosen=ctx.selection;
 if (chosen.lan_device && chosen.device && index(allowed,chosen.lan_device+':'+chosen.device)>=0 &&
     (opening || ctx.mode=='direct' || ctx.mode=='uplink')) {
  if (!length(result) || result[0][0]!=chosen.lan_device || result[0][1]!=chosen.device)
   push(result,[chosen.lan_device,chosen.device]);
 }
 return result;
}
function forwarding(on) {
 let ctx=snapshot();
 for (let path in paths(ctx,!on)) {
  let args=['FORWARD','-i',path[0],'-o',path[1],'-m','comment','--comment','cm2012-uplink6','-j','DROP'];
  let check=['ip6tables','-w','2','-C'];for (let arg in args) push(check,arg);
  let exists=status(check);
  if (exists!=0 && exists!=1 && exists!=256) return false;
  if (on) {
   if (exists!=0) {
    let add=['ip6tables','-w','2','-I'];for (let arg in args) push(add,arg);
    if (!run(add) || !run(check)) return false;
   }
  } else {
   while (exists==0) {
    let remove_rule=['ip6tables','-w','2','-D'];for (let arg in args) push(remove_rule,arg);
    if (!run(remove_rule)) return false;
    exists=status(check);
   }
   if (exists!=1 && exists!=256) return false;
  }
 }
 return true;
}
function forwarding_open(ctx) {
 for (let path in paths(ctx,true)) {
  let code=status(['ip6tables','-w','2','-C','FORWARD','-i',path[0],'-o',path[1],
   '-m','comment','--comment','cm2012-uplink6','-j','DROP']);
  if (code!=1 && code!=256) return false;
 }
 return true;
}
function dhcp_rule(device) {
 return ['INPUT','-i',device,'-p','udp','--dport','547','-m','comment','--comment','cm2012-direct6-dhcp','-j','DROP'];
}
function server_gate(on,ctx) {
 let marker=state+'/ipv6.dhcp';
 if (on && ctx.mode!='direct' && !ctx.owned && !lstat(marker)) return true;
 if (on) write(marker,'1');
 for (let device in ['ap0','br-lan']) {
  let args=dhcp_rule(device), check=['ip6tables','-w','2','-C'];
  for (let arg in args) push(check,arg);
  let exists=status(check);
  if (exists!=0 && exists!=1 && exists!=256) return false;
  if (on) {
   if (exists!=0) {
    let add=['ip6tables','-w','2','-I'];for (let arg in args) push(add,arg);
    if (!run(add) || !run(check)) return false;
   }
  } else {
   while (exists==0) {
    let remove_rule=['ip6tables','-w','2','-D'];for (let arg in args) push(remove_rule,arg);
    if (!run(remove_rule)) return false;
    exists=status(check);
   }
   if (exists!=1 && exists!=256) return false;
  }
 }
 if (!on) remove(marker);
 return true;
}
function server_open() {
 for (let device in ['ap0','br-lan']) {
  let args=['ip6tables','-w','2','-C'];for (let arg in dhcp_rule(device)) push(args,arg);
  let code=status(args);if (code!=1 && code!=256) return false;
 }
 return true;
}
function check(ctx) {
 let selected=ctx.selection;
 if (!ctx.owned || ctx.proxy!='0' || !selected.owned ||
     current.get('network',selected.child,'delegate')!='1' ||
     current.get('network',selected.child,'device')!='@'+selected.parent ||
     current.get('network',selected.child,'auto')!='0') return false;
 selected.direct_ready=true;
 if (lib.ipv6_status(selected,ctx.parent,ctx.child,routed,ctx.lan).state!='direct') return false;
 let pool=lib.ipv6_pool(selected,ctx.child,ctx.lan);
 if (!pool || !kernel_address(selected.lan_device,pool['local-address'].address) ||
     !match(ctx.zone,/^[a-zA-Z0-9_]{1,16}$/)) return false;
 if (!run(['ip6tables','-w','2','-C','FORWARD','-i',selected.lan_device,'-m','comment','--comment',
           '!fw3','-j','zone_lan_forward']) ||
     !run(['ip6tables','-w','2','-C','zone_'+ctx.zone+'_dest_ACCEPT','-o',selected.device,'-m','comment','--comment',
           '!fw3','-j','ACCEPT']) ||
     !run(['ip6tables','-w','2','-C','zone_lan_forward','-m','comment','--comment',
           '!fw3: Zone lan to '+ctx.zone+' forwarding policy','-j','zone_'+ctx.zone+'_dest_ACCEPT']) ||
     !run(['ip6tables','-w','2','-C','INPUT','-i',selected.device,'-m','comment','--comment',
           '!fw3: CM2012 IPv6 uplink input deny','-j','reject'])) return false;
 for (let device in ['all',selected.lan_device,selected.device])
  if (trim(readfile('/proc/sys/net/ipv6/conf/'+device+'/forwarding') || '')!='1') return false;
 let route=capture(['ip','-6','route','get','2000::1','from',pool['local-address'].address]);
 let exit_route=match(route,/ via ([a-f0-9:]+) +dev ([a-z0-9_-]+)( |\n|$)/i);
 if (!exit_route || exit_route[2]!=selected.device) return false;
 let local=match(capture(['ip','-o','-6','addr','show','dev',selected.lan_device,'scope','link']),/ inet6 (fe[89ab][a-f0-9:]+)\//i);
 if (!local) return false;
 let listeners=capture(['netstat','-ln']), tcp=false,udp=false;
 for (let line in split(listeners,'\n')) if (index(line,' '+local[1]+':53 ')>=0 || index(line,' ['+local[1]+']:53 ')>=0) {
  if (match(line,/^tcp/)) tcp=true;if (match(line,/^udp/)) udp=true;
 }
 if (!tcp || !udp || !run(['pidof','odhcpd'])) return false;
 ctx.prefix=pool.address+'/62';ctx.link_local=local[1];return true;
}
function advertise(mode,ctx) {
 current=cursor();
 if (!current.load('dhcp')) die('DHCP configuration unavailable');
 let plan=lib.ipv6_ra_plan(current,mode,ctx.link_local);
 let generation=null;
 if (ctx.token && lstat(journal+'/applied/complete')) {
  generation=sha256(readfile(journal+'/applied/cm2012') || '');
  if (!match(ctx.token,/^[a-f0-9-]{36}$/) ||
      (mode=='server' && (ctx.token!=ctx.pending_token || generation!=ctx.generation))) die('IPv6 transaction owner changed');
  // A persistent journal authorizes owned withdrawal even after RAM loss or restoration of BEFORE.
  // Publication still requires the live pending token and exact applied configuration.
 }
 if (!plan.changed) return false;
 if (generation) write(journal+'/ipv6-runtime.json',sprintf('%J',{generation,token:ctx.token,before:plan.before,after:plan.after}));
 lib.ipv6_ra_apply(current,plan);
 if (!current.commit('dhcp') || !chmod('/etc/config/dhcp',0600)) die('DHCP configuration commit failed');
 return true;
}
const io={
 lock:function() {
  let owner=getenv('CM2012_IPV6_WRITER_TOKEN');
  if (owner) return writer.delegated(owner);
  held=writer.acquire('ipv6',trim(readfile('/proc/sys/kernel/random/uuid') || ''));return !!held;
 },
 unlock:function() {if (held) {if (!writer.release(held)) die('IPv6 writer lock removal failed');held=null;}},
 context:snapshot,check,gate:forwarding,server_gate,advertise,
 reload:function() {return run(['/etc/init.d/odhcpd','reload']);},
 clear_ready:function() {remove(state+'/ipv6.direct');},
 publish:function(ctx) {write(state+'/ipv6.direct',sprintf('%J',{generation:ctx.generation,prefix:ctx.prefix}));},
 blocked:function(on) {if (on) write(state+'/ipv6.blocked','1');else remove(state+'/ipv6.blocked');},
 freeze:function(ctx) {write(state+'/ipv6.freeze',ctx.generation);},
 thaw:function(ctx) {
  if (ctx.mode!='direct' && !ctx.owned && !ctx.offline && !server_gate(false,ctx)) die('DHCPv6 gate cleanup failed');
  remove(state+'/ipv6.freeze');
 }
};
const service=factory.create(io);
mkdir(state,0700);
let action=ARGV[0], result={};
if (action=='resume') {
 if (!match(ARGV[1] || '',/^[a-f0-9]{64}$/)) die('Invalid IPv6 generation');
 result=service.resume(ARGV[1]);
} else if (action=='pause') result=service.pause(null,true);
else if (action=='freeze') result=service.freeze();
else if (action=='thaw') result=service.thaw();
else if (action=='ready') {
 let ctx=snapshot(),ready={};try {ready=json(readfile(state+'/ipv6.direct') || '{}');}catch(error) {}
 if (ctx.mode!='direct' || ctx.rollback || ctx.frozen || ctx.firewall_busy || !check(ctx) || !forwarding_open(ctx) || !server_open() ||
     ready.generation!=ctx.generation || ready.prefix!=ctx.prefix || current.get('dhcp','lan','ra')!='server') exit(1);
 exit(0);
} else die('Invalid IPv6 action');
if (result.error) {warn(result.error+'\n');exit(result.protected_path ? 1 : 2);}
if ((result.busy || result.blocked) && action!='resume') exit(1);
