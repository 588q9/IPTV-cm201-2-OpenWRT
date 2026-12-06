'use strict';
// Composition facade. Modules load once, then share one per-service context.
const transaction_module=loadfile('/usr/libexec/cm2012-proxy-transaction.uc')();
const subscription_module=loadfile('/usr/libexec/cm2012-proxy-subscription.uc')();
const guard_module=loadfile('/usr/libexec/cm2012-proxy-guard.uc')();
function create(io,lib) {
 const root='/etc/cm2012-proxy', journal='/etc/cm2012-proxy-transaction', state='/tmp/cm2012-proxy', updating=state+'/update', undo=root+'/update-undo';
 const reconcile_failure=state+'/last-reconcile-failure';
 const ctx={io,lib,root,journal,state,updating,undo,reconcile_failure};
 function data(path,fallback) { try {return json(io.read(path) || 'null') || fallback;} catch(e) {return fallback;} }
 function setstate(value,error) {io.write(state+'/status',sprintf('%J',{state:value,error:error || ''}));}
 function stage(value) {io.write(state+'/stage',value);}
 function failure(error,step) {
  let message=type(error)=='string'?error:error?.message||'';
  if(index(message,'Subscription TLS failed')>=0)return step=='providers'?'订阅集合 HTTPS/TLS 握手失败，尚未下载到完整规则；请检查规则源和当前直连出口。':'订阅 HTTPS/TLS 握手失败，尚未下载到配置；请检查订阅服务和当前直连出口。';
  if(index(message,'Subscription certificate failed')>=0)return step=='providers'?'订阅集合 HTTPS 证书校验失败，请检查设备时间和规则源证书。':'订阅 HTTPS 证书校验失败，请检查设备时间和服务证书。';
  if(index(message,'Subscription DNS failed')>=0)return step=='providers'?'订阅集合域名解析失败，请检查当前上联 DNS。':'订阅域名解析失败，请检查当前上联 DNS。';
  if(index(message,'Subscription HTTP failed')>=0)return step=='providers'?'订阅集合服务器拒绝请求，请检查规则地址及服务访问限制。':'订阅服务器拒绝请求，请检查订阅是否有效及服务访问限制。';
  if(index(message,'Subscription timed out')>=0)return step=='providers'?'订阅集合下载超时，请检查当前出口能否直连规则源。':'订阅下载超时，请检查当前出口能否直连订阅服务。';
  if(index(message,'Rule provider limit')>=0)return '订阅规则集合超过上限，最多支持 64 个规则集合；未应用新配置。';
  if(index(message,'Proxy provider limit')>=0)return '订阅节点集合超过上限，最多支持 32 个节点集合；未应用新配置。';
  if(index(message,'Provider payload size limit')>=0)return '订阅集合总大小超过 16 MiB 上限，未应用新配置。';
  if(index(message,'HTTP provider required')>=0 || index(message,'HTTPS required')>=0)return '订阅集合仅支持 HTTP 类型和 HTTPS 下载地址，请检查集合配置。';
  if(index(message,'Invalid provider')>=0)return '订阅中的节点或规则集合格式无效，请检查集合配置。';
  if(index(message,'Rule provider format unsupported')>=0)return '规则集合仅支持 YAML 或文本格式，当前不支持此集合格式。';
  if(index(message,'Subscription rule text invalid')>=0)return '订阅规则文本格式无效，未应用新配置。';
  if(index(message,'GitHub rule API rate limited')>=0)return 'GitHub 官方规则接口拒绝请求或触发频率限制，请稍后重试；未应用新配置。';
  if(index(message,'Geodata rules require locked assets')>=0)return '订阅所需地理数据库未就绪；目前支持经校验的 GEOIP 国家库，GEOSITE 和 IP-ASN 暂不支持。';
  if(index(message,'Subscription YAML invalid')>=0 || index(message,'Invalid subscription')>=0)return '订阅格式无效，需要 Clash/Mihomo YAML 配置。';
  let messages={download:'订阅下载失败，请检查当前出口、订阅有效期及 HTTPS 地址。',providers:'订阅中的节点或规则集合下载失败。',compile:'订阅节点、策略组或规则不受支持。',check:'Mihomo 配置检查失败，未启用分流。',start:'Mihomo、TUN、API 或 DNS 未就绪，已恢复原配置。',routes:'分流规则应用失败，已恢复原配置。'};
  return messages[step] || '代理应用失败，已恢复原配置；订阅地址仍保留。';
 }
 // One process may nest recovery helpers; other processes always try a real file lock.
 // Recovery closures call context methods after every module has initialized.
 let decision_depth=0,writer_handle,release,release_safely;
 function decided(fn) {
  if(decision_depth)return fn();
  if(!io.decision_lock())return {error:'代理事务正在处理，请稍后重试。'};
  decision_depth=1;let result;
  try {if(writer_handle)release();result=fn();}
  catch(error){result={error:release_safely()?'代理操作失败，恢复记录已保留。':'网络写入锁未释放，请保持服务停用并本地检查。'};}
  decision_depth=0;io.decision_unlock();return result;
 }
 function mutation(fn) {let result=decided(fn);if(result?.error)die(result.error);return result;}
 function serialized(fn) {return function(a){return decided(function(){return fn(a);});};}
 function busy() {return io.exists('/tmp/cm2012-wifi/pending') || io.exists('/etc/cm2012-transaction');}
 function acquire(owner) {
  if(writer_handle)return false;
  writer_handle=io.writer_acquire(owner || null);return !!writer_handle;
 }
 release=function(owner) {
  let handle=writer_handle;
  if(owner && handle && handle.token!=owner)die('Writer ownership changed');
  if(!handle && owner && io.writer_owned(owner))handle={owner:'proxy',token:owner};
  if(handle && !io.writer_release(handle))die('Writer release failed');
  writer_handle=null;return true;
 };
 release_safely=function(owner){try {return release(owner);}catch(error){return false;}};
 function cmd(a) {if(!io.run(a)) die('Local operation failed');}
 function absent(a) {
  // A missing TUN can make an exact delete fail even after its route vanished.
  // Query without a device selector, then compare the device in JSON instead.
  if(a[2]=='route') {
   let routes=json(io.capture(['ip','-j','-4','route','show','table',a[5],'exact',a[6],'proto',a[10],'metric',a[12]]));
   if(type(routes)!='array')die('Route inspection failed');
   for(let route in routes)if(route.dev==a[8])return false;
   return true;
  }
  let query=[];for(let value in a)push(query,value);query[3]='show';
  return !length(trim(io.capture(query)));
 }
 function withdraw(reload) {
  let manifest=data(root+'/routes.json',[]);
  // Exact inverse entries only: no table flush or priority-only deletions.
  for(let i=length(manifest)-1;i>=0;i--) {let a=manifest[i];a[3]='del';if(!io.run(a) && !absent(a))die('Exact policy withdrawal failed');}
  io.remove(root+'/routes.json');io.firewall({});if(reload!=false)cmd(['/sbin/fw3','reload']);io.remove(state+'/routing');
 }
 function install(env) {
  if(busy()) die('Network transaction pending');
  let plan=lib.policy(env,io.capture(['ip','-4','rule','show']),io.capture(['ip','-4','route','show','table','2022']));
  io.firewall(lib.firewall(env));cmd(['/sbin/fw3','reload']);
  // Persist intentions before mutation so an abrupt reboot is recoverable.
  io.write(root+'/routes.json',sprintf('%J',plan));io.sync();
  for(let i=0;i<length(plan);i++)cmd(plan[i]);
  io.write(state+'/routing',sprintf('%J',{lan_device:env.lan_device,lan_ip:env.lan_ip}));
 }
 function start_checked(token,update_token,recovery_check) {
  function check() {if(token && !ctx.alive(token))die('Transaction expired');if(update_token && !ctx.update_alive(update_token))die('Update cancelled');if(recovery_check)recovery_check();}
  mutation(function(){check();stage('start');io.remove(state+'/external-health');io.remove(state+'/local-ready');withdraw();cmd(['/etc/init.d/cm2012-mihomo','restart']);});
  if(!io.health(true))die('Core is not ready');
  mutation(function(){check();stage('routes');install(io.env());io.write(state+'/failures','0');io.remove(state+'/disable-pending');setstate('active');});
 }
 function suspend() {try {withdraw();setstate(io.config().enabled=='1'?'degraded':'disabled');return {};}catch(e){return {error:'撤销代理接管失败。'};}}
 ctx.data=data;
 ctx.setstate=setstate;
 ctx.stage=stage;
 ctx.failure=failure;
 ctx.decided=decided;
 ctx.mutation=mutation;
 ctx.serialized=serialized;
 ctx.busy=busy;
 ctx.acquire=acquire;
 ctx.release=release;
 ctx.release_safely=release_safely;
 ctx.cmd=cmd;
 ctx.withdraw=withdraw;
 ctx.install=install;
 ctx.start_checked=start_checked;
 ctx.suspend=suspend;
 subscription_module.create(ctx);transaction_module.create(ctx);guard_module.create(ctx);
 return {save_subscription:serialized(ctx.save_subscription),apply:serialized(ctx.apply),transaction:ctx.transaction,confirm:serialized(ctx.confirm),rollback:serialized(ctx.rollback),disable:serialized(ctx.disable),
  update_subscription:serialized(ctx.update_subscription),update:ctx.update,status:ctx.status,guard:serialized(ctx.guard),recover:serialized(ctx.recover),suspend:serialized(suspend),reconcile:serialized(ctx.reconcile)};
}
return {create};
