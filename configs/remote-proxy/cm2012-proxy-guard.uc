'use strict';
// Initialized by the facade; all cross-module calls use the shared context.
function create(ctx) {
 const io=ctx.io,lib=ctx.lib,root=ctx.root,journal=ctx.journal,state=ctx.state,updating=ctx.updating,undo=ctx.undo,reconcile_failure=ctx.reconcile_failure;
 function external_check() {
  let c=io.config(),now=io.now(),record=ctx.data(state+'/external-health',{});
  if(record.revision!=(c.revision||'0') || int(record.checked||'0')>now)record={};
  if(type(record.checked)=='int' && now-record.checked<60)return;
  function probe() {try {return io.external_health()===true;}catch(error){return false;}}
  let healthy=probe(),failures=healthy?0:int(record.failures||'0')+1;
  if(failures>2)failures=2;
  record.revision=c.revision||'0';record.checked=now;record.state=healthy?'available':'unavailable';record.failures=failures;
  if(failures>=2 && (type(record.attempted)!='int' || now-record.attempted>=300)) {
   // Persist the attempt before I/O: a killed probe cannot defeat the cooldown.
   record.attempted=now;record.error='';io.write(state+'/external-health',sprintf('%J',record));
   let flushed=false;try {flushed=io.flush_dns()===true;}catch(error){}
   if(flushed) {
    let count=int(record.recoveries||'0');record.recoveries=count<1000000?count+1:1000000;
    healthy=probe();record.state=healthy?'available':'unavailable';record.failures=healthy?0:2;
    record.error=healthy?'':'still_unavailable';
   } else record.error='cache_flush_failed';
  }
  if(healthy)record.error='';
  record.checked=io.now();io.write(state+'/external-health',sprintf('%J',record));
 }
 function guard() {
  if(io.exists(journal+'/rolling-back'))return ctx.rollback_internal(true,true);
  if(io.exists(updating+'/cancelled-token')) {try {ctx.cancel_update(true);}catch(error){ctx.setstate('failed','更新恢复未完成，记录已保留。');}return;}
  if(io.exists(undo) && !io.exists(updating)) {try {let result=ctx.recover_update(null,true);if(!result.deferred)io.remove(state+'/update-error');}catch(error){ctx.setstate('failed','更新恢复未完成，记录已保留。');}return;}
  if(io.exists(journal+'/prepared') && io.now()>=int(io.read(journal+'/deadline')||'0')) {
   let ready=io.exists(journal+'/ready');
   let result=ctx.rollback_internal(null,true);
   if(!result.error)io.write(state+'/apply-error',ready?'90 秒内未确认，已恢复上一配置；订阅地址仍保留。':'代理准备超过 5 分钟，已恢复上一配置；订阅地址仍保留。');
   return;
  }
  if(io.exists(updating) && io.now()>=int(io.read(updating+'/deadline')||'0')) {try {ctx.cancel_update(true);io.write(state+'/update-error','订阅更新超时，正在保留或恢复上一配置。');}catch(error){ctx.setstate('failed','更新恢复未完成，记录已保留。');}return;}
  if(ctx.busy()) {
   ctx.cancel_update(false);
   if(io.config().enabled!='1' && io.exists(state+'/disable-pending'))return {deferred:true};
   // Lifecycle suspension already removed takeover. Do not race bridge rebuilds
   // with another firewall reload on every guard tick.
   if(!io.exists(root+'/routes.json') && !io.exists(state+'/routing'))return {deferred:true};
   return ctx.suspend();
  }
  if(io.config().enabled!='1') {
   io.remove(state+'/local-ready');
   if(io.exists(state+'/disable-pending'))return ctx.complete_disable();
   return;
  }
  if(io.exists(journal) && !io.exists(journal+'/ready')) {
   // The new core is not expected before download/validation completes.
   // Continue protecting an already active old core while it is still routed.
   if(io.exists(state+'/routing')) {
    let failures=lib.guard(int(io.read(state+'/failures')||'0'),io.health(false));io.write(state+'/failures',''+failures);
    if(failures>=3){ctx.suspend();ctx.setstate('checking','上一核心异常，准备新配置期间暂时恢复直连。');}
   } else io.write(state+'/failures','0');
   return;
  }
  let n=lib.guard(int(io.read(state+'/failures')||'0'),io.health(false));io.write(state+'/failures',''+n);
  io.write(state+'/local-ready',n==0?'1':'0');
  let routing=io.exists(state+'/routing');
  if(n>=3) {
   // Give an existing reconcile worker time to start and verify a core while traffic is direct.
   if(!routing && io.read(updating+'/mode')=='reconcile' && io.exists(root+'/active.json'))return;
   ctx.cancel_update(false);
   if(routing || io.exists(root+'/routes.json') || n==3 || ctx.data(state+'/status',{}).state!='degraded') {
    let direct=ctx.suspend();
    if(direct.error)return direct;
    ctx.setstate('degraded','核心、TUN、API 或 DNS 异常，已恢复直连。');
   }
   return ctx.retry_reconcile();
  }
  if(n==0 && !routing && !io.exists(journal))return ctx.retry_reconcile();
  if(n==0 && routing && !io.exists(journal) && !io.exists(updating) && !io.exists(undo))external_check();
  let last=int(io.read(root+'/last-update')||'0');if(last>io.now())last=0;
  if(!io.exists(journal) && !io.exists(updating) && io.now()-last>=86400 && io.now()-int(io.read(state+'/last-update-attempt')||'-900')>=900)ctx.update_subscription({expected_revision:io.config().revision||'0'});
 }
 function status() {
  let s=ctx.data(state+'/status',{state:'disabled'}), c=io.config(), route=ctx.data(state+'/routing',{}), active=ctx.data(root+'/active.json',{});
  let ready=io.exists(journal+'/ready'), remaining=ready?int(io.read(journal+'/deadline')||'0')-io.now():0;
  let external=ctx.data(state+'/external-health',{}),core_ready=c.enabled=='1' && io.read(state+'/local-ready')=='1' && io.exists(state+'/routing');
  let fresh=core_ready && !ctx.busy() && !io.exists(journal) && !io.exists(updating) && !io.exists(undo) && external.revision==(c.revision||'0') && type(external.checked)=='int' && external.checked<=io.now() && io.now()-external.checked<=180;
  let external_state=fresh && (external.state=='available' || external.state=='unavailable')?external.state:'unknown';
  let disabling=c.enabled!='1' && io.exists(state+'/disable-pending');
  return {state:disabling?'failed':s.state,error:disabling?(s.error || '停用尚未完成，守卫将重试。'):(s.error || ''),revision:c.revision||'0',enabled:c.enabled=='1',version:io.version(),lan_device:route.lan_device||'',lan_ip:route.lan_ip||'',
   core_ready,disable_pending:disabling,external_state,external_checked_at:fresh?external.checked:0,dns_recoveries:fresh?int(external.recoveries||'0'):0,
   dns_recovery_error:fresh && (external.error=='cache_flush_failed' || external.error=='still_unavailable')?external.error:'',
   subscription_saved:lib.https(c.subscription_url||'')?true:false,pending_ready:ready,remaining:remaining>0?remaining:0,stage:io.read(state+'/stage')||'idle',apply_error:io.read(state+'/apply-error')||'',
   routing_ready:io.exists(state+'/routing'),tun_ready:io.exists('/sys/class/net/mihomo0'),pending:io.exists(journal),pending_token:io.read(journal+'/token')||'',updating:io.exists(updating),update_error:io.read(state+'/update-error')||'',
   timeout:90,dashboard:active['external-controller-tls']?'https://'+active['external-controller-tls']+'/ui/':'',ipv6_covered:false,failure_policy:'restore_direct'};
 }
 ctx.external_check=external_check;
 ctx.guard=guard;
 ctx.status=status;
}
return {create};
