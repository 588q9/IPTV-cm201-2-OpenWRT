'use strict';
// Keep DHCPv6 running during RA withdrawal so existing IA_PD routes survive.
function create(io) {
 function revoke(context,force) {
  io.clear_ready();
  // Before network/odhcpd startup there is no live LAN to protect or daemon to HUP.
  if (!context.offline && !io.gate(true)) die('Forwarding gate unavailable');
  // An empty-prefix ADVERTISE makes older try-mode clients stay stateless.
  // Keep the daemon and its leases alive, but withhold requests until PD is ready.
  if (!context.offline && !io.server_gate(true,context)) die('DHCPv6 gate unavailable');
  let changed=io.advertise('disabled',context);
  if (!context.offline && context.dhcp_running && (changed || force) && !io.reload()) die('RA reload failed');
 }
 function execute_locked(action,expected,force) {
  let context=null;
  try {
   context=io.context();
   if (expected && expected!=context.generation) return {stale:true};
   if (action=='thaw') {
    if (context.rollback && !context.finishing) return {blocked:true};
    io.thaw(context);return {};
   }
   if (action=='freeze') {io.freeze(context);revoke(context,true);return {};}
   if (action=='pause') {revoke(context,force);return {};}
   if (context.mode!='direct') return {ignored:true};
   if (context.offline || context.firewall_busy || context.rollback || context.frozen || context.proxy!='0' ||
       (context.token && context.token!=context.pending_token)) {
    revoke(context,false);io.blocked(context.proxy!='0');return {blocked:true};
   }
   if (!io.check(context)) {
    revoke(context,false);io.blocked(false);return {waiting:true};
   }
   if (!io.gate(false)) die('Unable to open forwarding');
   let changed=io.advertise('server',context);
   if (changed && !io.reload()) die('RA reload failed');
   if (!io.server_gate(false,context)) die('Unable to release DHCPv6 requests');
   io.publish(context);io.blocked(false);return {state:'direct'};
  } catch(error) {
   let protected_path=false;
   try {
    io.clear_ready();protected_path=context && context.offline ? true : io.gate(true);
    if (protected_path && context && !context.offline) io.server_gate(true,context);
    if (protected_path && context && io.advertise('disabled',context) && !context.offline && context.dhcp_running) io.reload();
    io.blocked(true);
   } catch(recovery) {}
   return {error:'IPv6 转发或公告未就绪，已保留恢复状态。',protected_path};
  }
 }
 function execute(action,expected,force) {
  if (!io.lock()) return {busy:true};
  let result=execute_locked(action,expected,force);io.unlock();return result;
 }
 return {
  resume:function(generation) {return execute('resume',generation,false);},
  pause:function(generation,force) {return execute('pause',generation,force);},
  freeze:function() {return execute('freeze',null,true);},
  thaw:function() {return execute('thaw',null,false);}
 };
}
return {create};
