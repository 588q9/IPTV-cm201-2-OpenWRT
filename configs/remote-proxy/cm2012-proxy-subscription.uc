'use strict';
// Initialized by the facade; all cross-module calls use the shared context.
function create(ctx) {
 const io=ctx.io,lib=ctx.lib,root=ctx.root,journal=ctx.journal,state=ctx.state,updating=ctx.updating,undo=ctx.undo,reconcile_failure=ctx.reconcile_failure;
 function update_owned(token) {return !!token && io.read(updating+'/token')==token && io.read(updating+'/revision')==(io.config().revision||'0');}
 function update_alive(token) {return update_owned(token) && !ctx.busy() && !io.exists(journal) && io.now()<int(io.read(updating+'/deadline')||'0');}
 function discard_update_undo(token) {if(io.read(undo+'/token')==token){io.remove_tree(undo);io.sync();}}
 function recover_update(token,restart) {
  if(!io.exists(undo) || (token && io.read(undo+'/token')!=token))return {};
  let owner=io.read(undo+'/token'), revision=io.read(undo+'/revision');
  // Live tokens disappear on cancel/reboot: durable undo is the recovery authority.
  if(revision!=(io.config().revision||'0')) {discard_update_undo(owner);return {superseded:true};}
  function owns() {if(io.read(undo+'/token')!=owner || revision!=(io.config().revision||'0'))die('Recovery superseded');}
  if(io.exists(undo+'/published')) {
   if(!io.exists(undo+'/files-restored')) {
    let files=[root+'/active.json',root+'/subscription.json',root+'/environment.json'];
    for(let i=0;i<length(files);i++) {
     owns();if(io.exists(undo+'/absent'+i))io.remove(files[i]);
     else if(!io.copy(undo+'/before'+i,files[i]))die('Update recovery failed');
    }
    io.sync();io.write(undo+'/files-restored','1');io.sync();
   }
   if(io.config().enabled=='1') {
    io.write(undo+'/runtime-pending','1');io.sync();
    if(restart!=true || ctx.busy()) {
     if(restart==true) {let stopped=ctx.suspend();if(stopped.error)die('Deferred suspension failed');}
     ctx.setstate('rolling_back','旧配置文件已恢复，等待网络就绪后恢复服务。');return {deferred:true};
    }
    ctx.start_checked(null,null,owns);owns();
   }
  }
  discard_update_undo(owner);return {recovered:true};
 }
 function clear_update(failed) {
  if(failed && io.read(updating+'/mode')=='reconcile')io.write(reconcile_failure,''+io.now());
  io.remove_tree(updating);
 }
 function cancel_update(restart) {
  let token=io.read(updating+'/token')||io.read(updating+'/cancelled-token');if(!token)return {};
  // Invalidate before stopping; no delayed spawn can become a writer afterwards.
  io.write(updating+'/cancelled-token',token);io.remove(updating+'/token');
  if(io.stop_worker('update',token)!==true)die('Update worker still running');
  ctx.release(token);
  let result=recover_update(token,restart);
  clear_update(true);return result;
 }
 function save_subscription(a) {
  if(!lib.https(a.subscription_url))return {error:'请输入有效的 HTTPS 订阅地址。'};
  if(a.expected_revision!=(io.config().revision||'0'))return {error:'配置版本已变化，请刷新。'};
  if(!ctx.acquire())return {error:'配置事务正忙。'};
  try {
   let c=io.config();
   if(a.expected_revision!=(c.revision||'0') || ctx.busy() || io.exists(journal)) {ctx.release();return {error:'配置版本已变化或存在待确认事务，请刷新。'};}
   if(io.exists(updating) || io.exists(undo)) {ctx.release();return {error:'订阅正在更新或恢复，请完成后再保存地址。'};}
   c.subscription_url=a.subscription_url;c.revision=''+(int(c.revision||'0')+1);io.save(c);io.sync();ctx.release();
   ctx.stage('saved');return {saved:true,revision:c.revision};
  }catch(e){ctx.release_safely();return {error:'订阅地址保存失败，请重试。'};}
 }
 function download(url,work,format,purpose) {if(!lib.https(url))die('HTTPS required');return io.fetch(url,work,format||'yaml',purpose);}
 function candidate(check,work) {
  check();
  ctx.stage('download');let c=io.config(), env=io.env(), raw=download(c.subscription_url,work), payloads={},environment=sprintf('%J',env);
  if(type(raw)!='object')die('Invalid subscription');env.secret=io.secret();
  check();
  ctx.stage('providers');
  function providers(key) {
   let value=raw[key];if(value==null)return {};if(type(value)!='object')die('Invalid provider');return value;
  }
  let proxies=providers('proxy-providers'), rules=providers('rule-providers');
  if(length(keys(proxies))>32)die('Proxy provider limit');
  if(length(keys(rules))>64)die('Rule provider limit');
  // Preflight both maps before downloading dependencies; malformed input must
  // not become an incidental property-access error or a misleading TLS error.
  for(let group in [proxies,rules])for(let name in keys(group)) {
   let provider=group[name];if(type(provider)!='object')die('Invalid provider');
   if(provider.type!='http')die('HTTP provider required');if(!lib.https(provider.url))die('HTTPS required');
  }
  for(let name in keys(rules))if(rules[name].format && index(['yaml','text'],rules[name].format)<0)die('Rule provider format unsupported');
  let payload_bytes=0;
  function collect(group,prefix) {
   for(let name in keys(group)) {
    check();let item=group[name],data=download(item.url,work,prefix?(item.format||'yaml'):'yaml',prefix?'rule':'proxy');check();
    let size=length(sprintf('%J',data));
    if(size>16777216-payload_bytes)die('Provider payload size limit');
    payload_bytes+=size;payloads[prefix+name]=data;
   }
  }
  collect(proxies,'');collect(rules,'rule:');
  ctx.stage('compile');let compiled=lib.compile(raw,env,payloads);
  check();
  io.write(work+'/candidate.json',sprintf('%J',compiled));
  ctx.stage('check');if(!io.test(work+'/candidate.json'))die('Candidate configuration rejected');
  check();
  let saved={};for(let key in ['proxies','proxy-providers','proxy-groups','rules','rule-providers'])if(raw[key]!=null)saved[key]=raw[key];
  return {compiled,saved,environment};
 }
 function publish(value) {
  if(io.exists(root+'/active.json') && !io.copy(root+'/active.json',root+'/previous.json'))die('Previous configuration unavailable');
  io.write(root+'/active.json',sprintf('%J',value.compiled));
  io.write(root+'/subscription.json',sprintf('%J',value.saved));io.write(root+'/environment.json',value.environment);io.sync();
 }
 function compile_current(token) {
  function check() {if(token && !ctx.alive(token))die('Transaction expired');}
  let value=candidate(check,root);ctx.mutation(function(){check();publish(value);io.remove(root+'/candidate.json');});
 }
 function update_subscription(a) {
  if(!io.ensure_guard())return {error:'健康守护未运行，无法安全更新。'};
  if(!ctx.acquire())return {error:'配置事务正忙。'};
  let token=null;
  try {
  if(ctx.busy() || io.exists(journal)) {ctx.release();return {error:'存在待确认事务。'};}
  if(a.expected_revision!=(io.config().revision||'0')) {ctx.release();return {error:'配置版本已变化。'};}
  if(io.exists(undo)) {ctx.release();return {error:'上次订阅更新等待恢复。'};}
  if(io.exists(updating)) {let token=io.read(updating+'/token');ctx.release();return {updating:true,token:token||''};}
   token=io.uuid();
   if(!match(token||'',/^[a-f0-9-]{36}$/) || !io.mkdir(updating))die('Update unavailable');
   io.write(updating+'/revision',io.config().revision||'0');io.write(updating+'/deadline',''+(io.now()+300));
   io.write(updating+'/mode',a.reconcile?'reconcile':'subscription');io.write(updating+'/token',token);io.write(state+'/last-update-attempt',''+io.now());
   ctx.release();
   if(!io.spawn('update',token)) {cancel_update();return {error:'无法启动订阅更新。'};}
   return {updating:true,token};
  }catch(e){ctx.release_safely();if(io.read(updating+'/token')==token)clear_update(true);return {error:'无法准备订阅更新。'};}
 }
 function reconcile() {
  if(ctx.busy() || io.exists(journal))return ctx.suspend();
  let config=io.config();
  if(config.enabled!='1')return ctx.suspend();
  return update_subscription({expected_revision:config.revision||'0',reconcile:true});
 }
 function retry_reconcile() {
  if(io.exists(journal) || io.exists(updating) || io.exists(undo) || !io.exists(root+'/active.json'))return;
  let now=io.now(), last=io.read(reconcile_failure);
  if(last!=null && now-int(last)<60)return;
  try {lib.environment(io.env());}catch(error){return;}
  return reconcile();
 }
 function update(token) {
  if(!update_alive(token))return {error:'订阅更新已取消。'};
  let previous=io.read(root+'/active.json'), subscription=io.read(root+'/subscription.json'), environment=io.read(root+'/environment.json'), published=false,locked=false;
  function check() {if(!update_alive(token))die('Update cancelled');}
  try {
   let mode=io.read(updating+'/mode'), active=ctx.data(root+'/active.json',{}), env=io.env(), current_environment=sprintf('%J',env);
   if(mode=='reconcile')lib.environment(env);
   if(mode=='reconcile' && active['external-controller-tls']==env.lan_ip+':9091' && environment==current_environment) {
    check();
    // A core started before LAN readiness may have failed to bind its listeners.
    if(!io.health(false)) {
     ctx.mutation(function(){
      check();
      io.remove(state+'/external-health');
      ctx.cmd(['/etc/init.d/cm2012-mihomo','restart']);
     });
    }
    if(!io.health(true))die('Core unavailable');
    ctx.mutation(function(){
     check();
     if(!ctx.acquire(token))die('Configuration busy');
     locked=true;
     check();
     if(current_environment!=sprintf('%J',io.env()))die('LAN changed');
     ctx.withdraw();
     try {ctx.install(env);}catch(error){ctx.withdraw();die(error?.message||'Route restoration failed');}
     io.write(state+'/failures','0');
     ctx.setstate('active');
     ctx.release(token);locked=false;
    });
   } else {
    let value=candidate(check,updating);check();
    ctx.mutation(function(){check();if(!io.mkdir(undo))die('Undo record unavailable');
    io.write(undo+'/token',token);io.write(undo+'/revision',io.read(updating+'/revision'));
    let before=[previous,subscription,environment];
    for(let i=0;i<length(before);i++) {if(before[i]!=null)io.write(undo+'/before'+i,before[i]);else io.write(undo+'/absent'+i,'1');}
    // Persist undo data and publication intent before any active file changes.
    // Sync runs outside the network writer lock as well as all remote I/O.
    io.write(undo+'/published','1');io.sync();check();
    // Only publication owns the shared short lock; download/test/health never do.
    if(!ctx.acquire(token))die('Configuration busy');locked=true;check();
    if(value.environment!=sprintf('%J',io.env()))die('LAN changed');
    published=true;publish(value);ctx.release(token);locked=false;});
    if(io.config().enabled=='1')ctx.start_checked(null,token);
    check();io.write(root+'/last-update',''+io.now());
   }
   return ctx.mutation(function(){check();discard_update_undo(token);clear_update(false);io.remove(state+'/update-error');ctx.stage('idle');return {updated:true};});
  }catch(e){
   if(locked && !ctx.release_safely(token))return {error:'网络写入锁未释放，恢复记录已保留。'};
   return ctx.decided(function(){
    if(io.read(updating+'/token')!=token)return {error:'订阅更新已取消。'};
    let message=ctx.failure(e,io.read(state+'/stage'));
    if(published && update_owned(token)) {
     // A deadline forbids publication, not recovery. Do not pass it to old-core startup.
     io.write(updating+'/cancelled-token',token);io.remove(updating+'/token');
     try {
      let recovery=recover_update(token,true);
      if(recovery.deferred) {
       let reason='旧配置文件已恢复，等待网络就绪后恢复服务。';clear_update(true);io.write(state+'/update-error',reason);return {error:reason};
      }
     }
     catch(error){let reason='恢复未完成，备份已保留，守卫将重试。';io.write(state+'/update-error',reason);ctx.setstate('failed',reason);return {error:reason};}
    } else if(io.read(undo+'/token')==token)discard_update_undo(token);
    clear_update(true);io.write(state+'/update-error',message+' 现有配置已保留。');ctx.stage('idle');
    return {error:message};
   });
  }
 }
 ctx.update_owned=update_owned;
 ctx.update_alive=update_alive;
 ctx.discard_update_undo=discard_update_undo;
 ctx.recover_update=recover_update;
 ctx.clear_update=clear_update;
 ctx.cancel_update=cancel_update;
 ctx.save_subscription=save_subscription;
 ctx.download=download;
 ctx.candidate=candidate;
 ctx.publish=publish;
 ctx.compile_current=compile_current;
 ctx.update_subscription=update_subscription;
 ctx.reconcile=reconcile;
 ctx.retry_reconcile=retry_reconcile;
 ctx.update=update;
}
return {create};
