'use strict';
// Initialized by the facade; all cross-module calls use the shared context.
function create(ctx) {
 const io=ctx.io,lib=ctx.lib,root=ctx.root,journal=ctx.journal,state=ctx.state,updating=ctx.updating,undo=ctx.undo,reconcile_failure=ctx.reconcile_failure;
 function alive(token) {return io.read(journal+'/token')==token && !io.exists(journal+'/rolling-back') && io.now()<int(io.read(journal+'/deadline') || '0');}
 function backup() {
  let files=['/etc/config/cm2012_proxy',root+'/active.json',root+'/subscription.json',root+'/environment.json'];
  for(let i=0;i<length(files);i++) {
   if(io.exists(files[i])) {if(!io.copy(files[i],journal+'/before'+i)) die('Backup failed');}
   else io.write(journal+'/absent'+i,'1');
  }
 }
 function prepare(a) {
  if(!io.ensure_guard())return {error:'健康守护未运行，无法安全应用代理。'};
  let checked=lib.request(a,io.config().revision||'0');if(checked.error)return checked;
  let cancelled=ctx.cancel_update(true);if(cancelled.deferred || io.exists(undo))return {error:'上次更新等待恢复。'};
  if(!ctx.acquire()) return {error:'配置事务正忙。'};
  let prepared=false;
  try {
   let c=io.config(), checked=lib.request(a,c.revision || '0');
   if(checked.error) {ctx.release();return checked;}
   if(ctx.busy() || io.exists(journal)) {ctx.release();return {error:'已有网络或代理设置等待确认。'};}
   if(checked.enabled=='1' && io.ipv6_mode && io.ipv6_mode()=='direct') {ctx.release();return {error:'请先切回仅盒子自身 IPv6，再启用代理。'};}
   // Saving the source is independent of the reversible traffic activation.
   if(checked.subscription_url) {c.subscription_url=checked.subscription_url;io.save(c);io.sync();}
   if(checked.enabled=='1' && !lib.https(c.subscription_url)) {ctx.release();return {error:'请先保存有效的 HTTPS 订阅地址。'};}
   if(!io.mkdir(journal)) die('Journal unavailable');
   backup();let token=io.uuid();if(!match(token || '',/^[a-f0-9-]{36}$/)) die('Token unavailable');
   io.write(journal+'/token',token);io.write(journal+'/deadline',''+(io.now()+300));
   io.write(journal+'/request',sprintf('%J',checked));io.sync();io.write(journal+'/prepared','1');io.sync();prepared=true;
   io.remove(state+'/apply-error');io.write(state+'/failures','0');ctx.stage('queued');ctx.setstate('checking');
   ctx.release();return {token,timeout:90};
  } catch(e) {ctx.release_safely();if(!prepared)io.remove_tree(journal);return {error:'无法保存代理事务，未应用更改。'};}
 }
 function rollback_internal(restart,cancel) {return ctx.decided(function(){return ctx.rollback_body(restart,cancel);});}
 function rollback_body(restart,cancel) {
  if(!io.exists(journal+'/prepared'))return {error:'没有可恢复的完整事务。'};
  if(io.exists(journal+'/confirmed'))return {error:'事务已确认。'};
  let owner=io.read(journal+'/token');
  function owns() {if(io.read(journal+'/token')!=owner || !io.exists(journal+'/rolling-back'))die('Recovery superseded');}
  io.write(journal+'/rolling-back','1');io.remove(journal+'/ready');io.sync();ctx.setstate('rolling_back');
  try {
   if(cancel && io.stop_worker('transaction',owner)!==true)die('Transaction worker still running');
   if(restart!=false) {ctx.withdraw();ctx.cmd(['/etc/init.d/cm2012-mihomo','stop']);}
   if(!io.exists(journal+'/files-restored')) {
    let files=['/etc/config/cm2012_proxy',root+'/active.json',root+'/subscription.json',root+'/environment.json'];
    for(let i=0;i<length(files);i++) {
     owns();if(io.exists(journal+'/absent'+i))io.remove(files[i]);
     else if(!io.copy(journal+'/before'+i,files[i]))die('Recovery failed');
    }
    io.restore_config();io.sync();io.write(journal+'/files-restored','1');io.sync();
   }
   if(restart==false)ctx.withdraw(false);
   if(io.config().enabled=='1') {
    io.write(journal+'/runtime-pending','1');io.sync();
    // START=17 precedes netifd: boot must never wait for LAN or Mihomo here.
    if(restart==false || ctx.busy())return {rollback:true,deferred:true};
    ctx.start_checked(null,null,owns);owns();
   } else ctx.setstate('disabled');
   io.remove_tree(journal);io.sync();ctx.stage('idle');io.write(state+'/failures','0');return {rollback:true};
  }catch(e){ctx.setstate('failed','恢复未完成，记录已保留，守卫将重试。');return {error:'恢复未完成，记录已保留，守卫将重试。'};}
 }
 function apply(a) {
  let result=prepare(a);if(result.error)return result;
  if(!io.spawn('transaction',result.token)) {rollback_internal();return {error:'无法启动代理事务。'};}
  return result;
 }
 function transaction(expected_token) {
  let token=io.read(journal+'/token'), a=ctx.data(journal+'/request',{});
  if((expected_token && expected_token!=token) || !alive(token) || !io.exists(journal+'/prepared'))return {error:'事务已过期。'};
  try {
   ctx.setstate('checking');let c=io.config();c.enabled=a.enabled;c.revision=''+(int(c.revision || '0')+1);
   if(a.subscription_url)c.subscription_url=a.subscription_url;
   ctx.mutation(function(){if(!alive(token))die('Transaction expired');io.save(c);});
   if(c.enabled=='1') {ctx.compile_current(token);ctx.start_checked(token);} else {ctx.withdraw();ctx.cmd(['/etc/init.d/cm2012-mihomo','stop']);ctx.setstate('disabled');}
   return ctx.mutation(function(){if(!alive(token))die('Transaction expired');io.write(journal+'/deadline',''+(io.now()+90));io.write(journal+'/ready','1');ctx.stage('confirm');return {};});
  }catch(e){
   let message=ctx.failure(e,io.read(state+'/stage'));
   if(io.read(journal+'/token')==token) {rollback_internal();io.write(state+'/apply-error',message);ctx.stage('idle');}
   return {error:message};
  }
 }
 function confirm(a) {
  if(!a.token || a.token!=io.read(journal+'/token') || !alive(a.token) || !io.exists(journal+'/ready'))return {error:'令牌无效、服务未就绪或事务已过期。'};
  if(io.config().enabled=='1' && !io.health(false))return {error:'服务未就绪。'};
  if(!alive(a.token))return {error:'事务已进入恢复。'};
  io.write(journal+'/confirmed','1');io.sync();io.remove_tree(journal);ctx.stage('idle');return {confirmed:true};
 }
 function rollback(a) {
  if(!a.token || a.token!=io.read(journal+'/token'))return {error:'事务令牌无效。'};
  return rollback_internal(null,true);
 }
 function recover() {
  ctx.cancel_update(false);ctx.recover_update(null,false);
  if(io.exists(journal)) {
   if(io.exists(journal+'/prepared') && !io.exists(journal+'/confirmed'))return rollback_internal(false,true);
   io.remove_tree(journal);
  }
  // A tmpfs manifest is never assumed; remove persistent exact intentions first.
  try {ctx.withdraw(false);return {};}catch(e){return {error:'代理规则恢复失败。'};}
 }
 function complete_disable() {
  let withdrawn=ctx.suspend(),stopped=true;
  // Keep the emergency stop attempt even if exact withdrawal failed.
  try {ctx.cmd(['/etc/init.d/cm2012-mihomo','stop']);}catch(error){stopped=false;}
  if(withdrawn.error || !stopped) {
   let message='停用尚未完成，部分接管规则或核心可能仍在，守卫将重试。';
   ctx.setstate('failed',message);return {error:message};
  }
  io.remove(state+'/disable-pending');return {};
 }
 function disable(a) {
  let before=io.config();if(a.expected_revision!=null && a.expected_revision!=(before.revision||'0'))return {error:'配置版本已变化。'};
  ctx.cancel_update(false);
  if(!ctx.acquire())return {error:'配置事务正忙。'};
  try {
   let c=io.config();if(a.expected_revision!=null && a.expected_revision!=(c.revision||'0'))die('Stale revision');
   if(io.exists(journal)) {
    if(rollback_internal(false,true).error)die('Rollback failed');c=io.config();
   }
   c.enabled='0';c.revision=''+(int(c.revision||'0')+1);
   io.write(state+'/disable-pending','1');io.save(c);io.sync();ctx.release();
   let result=complete_disable();if(result.error)return result;
   if(io.exists(journal+'/files-restored'))io.remove_tree(journal);ctx.recover_update(null,false);ctx.stage('idle');return {disabled:true};
  }
  catch(e){ctx.release_safely();return {error:'停用失败，请刷新后重试。'};}
 }
 ctx.alive=alive;
 ctx.complete_disable=complete_disable;
 ctx.backup=backup;
 ctx.prepare=prepare;
 ctx.rollback_internal=rollback_internal;
 ctx.rollback_body=rollback_body;
 ctx.apply=apply;
 ctx.transaction=transaction;
 ctx.confirm=confirm;
 ctx.rollback=rollback;
 ctx.recover=recover;
 ctx.disable=disable;
}
return {create};
