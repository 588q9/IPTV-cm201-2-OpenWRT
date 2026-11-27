'use strict';
import { readfile, open, lstat, readlink, mkdir, rmdir, chmod, rename, unlink, symlink, lsdir } from 'fs';
import { sha256 } from 'digest';

const action = ARGV[0] || 'check', base = ARGV[1];
const saved = '/etc/cm2012-network-update';
let policy;
function fail(message) { die(message + '\n'); }
function write(path, value, mode) {
 let f = open(path, 'w', mode);
 if (!f || f.write(value) != length(value) || !f.close() || !chmod(path,mode)) fail('无法保存更新文件');
}
function equal(a,b) {
 if (!a || !b) return a == b;
 return a.kind == b.kind && a.mode == b.mode &&
  (a.kind == 'link' ? a.target == b.target : a.sha256 == b.sha256);
}
function info(path) {
 let s = lstat(path);
 if (!s) return null;
 if (s.type == 'link') return {mode:s.mode & 07777,kind:'link',target:readlink(path)};
 if (s.type != 'file') fail('目标存在不支持的文件类型');
 return {mode:s.mode & 07777,kind:'file',sha256:sha256(readfile(path))};
}
function parents(path, create) {
 let current = '';
 let parts = split(path,'/'); pop(parts);
 for (let p in parts) {
  if (!p) continue;
  current += '/' + p;
  let s = lstat(current);
  if (s && s.type != 'directory') fail('拒绝通过链接目录安装');
  if (!s && create && (!mkdir(current,0755) || !chmod(current,0755))) fail('无法创建安装目录');
 }
}
function under(path, roots) {
 for (let root in roots) if (path == substr(root,0,length(root)-1) || index(path,root) == 0) return true;
 return false;
}
function allowed(path) {
 if (type(path) != 'string' || !length(path) || length(path) > policy.limits.path_bytes ||
     !match(path,/^[A-Za-z0-9_+.\/@~-]+$/) || index(path,'/') == 0) return false;
 for (let part in split(path,'/')) if (!length(part) || part == '.' || part == '..') return false;
 if (under(path,policy.forbidden_roots)) return false;
 for (let root in policy.allowed_roots) if (index(path,root) == 0) return true;
 return contains(policy.allowed_files,path);
}
function exact(object, fields) {
 if (type(object) != 'object' || length(keys(object)) != length(fields)) return false;
 for (let field in fields) if (!(field in object)) return false;
 return true;
}
function contains(values, wanted) {
 for (let value in values) if (value == wanted) return true;
 return false;
}
function target(name, value) {
 let exception = false;
 for (let path in policy.public_link_targets) {
  let source_parts = split(name,'/'); pop(source_parts);
  let target_parts = split(path,'/'), filename = pop(target_parts);
  if (value == '/' + path || (join('/',source_parts) == join('/',target_parts) && value == filename)) exception = true;
 }
 if (type(value) != 'string' || !length(value) || length(value) > policy.limits.path_bytes ||
     (!exception && !match(value,/^[A-Za-z0-9_+.\/@~-]+$/))) fail('更新链接非法');
 let parts = index(value,'/') == 0 ? [] : split(name,'/');
 if (index(value,'/') != 0) pop(parts);
 for (let part in split(value,'/')) {
  if (!length(part) || part == '.') continue;
  if (part == '..') { if (!length(parts)) fail('更新链接越界'); pop(parts); }
  else push(parts,part);
 }
 let path = join('/',parts);
 if ((!allowed(path) && !contains(policy.public_link_targets,path)) || under(path,policy.web_roots) ||
     (!under(path,policy.link_roots) && !contains(policy.link_files,path))) fail('更新链接目标不公开');
 return path;
}
function record(path, r, before) {
 if (type(r) != 'object' || type(r.mode) != 'int' || r.mode < 0 || r.mode > 0777) fail('更新类型或权限错误');
 if (r.kind == 'file') {
  if (!exact(r,['kind','mode','sha256']) || type(r.sha256) != 'string' || !match(r.sha256,/^[a-f0-9]{64}$/)) fail('更新摘要非法');
 } else if (r.kind == 'link') {
  if (!exact(r,['kind','mode','target']) || r.mode != 0777 || under(path,policy.web_roots) ||
      (!under(path,policy.link_roots) && !contains(policy.link_files,path) && !policy.fixed_links[path])) fail('更新链接非法');
  if (policy.fixed_links[path] && r.target != policy.fixed_links[path]) fail('地理数据库链接非法');
  target(path,r.target);
 } else fail('更新记录类型非法');
 if (!before && policy.fixed_links[path] && (r.kind != 'link' || r.target != policy.fixed_links[path])) fail('地理数据库链接非法');
}
function planned_directory(path, m, phase) {
 for (let name, row in m.files)
  if (row[phase] != null && index(name,path + '/') == 0) return true;
 return false;
}
function chain(path, r, m, phase) {
 let seen = {}; seen[path] = true;
 for (let hop = 0; hop < policy.limits.link_hops; hop++) {
  // Inspect the original traversal too: normalizing symlink/../x first is unsafe.
  let absolute = r.target;
  if (index(absolute,'/') != 0) {
   let directory = split(path,'/'); pop(directory);
   absolute = '/' + join('/',directory) + '/' + absolute;
  }
  parents(absolute,false);
  let walked = [], original = split(absolute,'/'); pop(original);
  for (let part in original) {
   if (!length(part) || part == '.') continue;
   if (part == '..') pop(walked); else push(walked,part);
   let parent = join('/',walked);
   if (m.files[parent]) fail('更新链接经过非目录');
   let state = lstat('/' + parent);
   if (state && state.type != 'directory') fail('更新链接经过非目录');
   if (!state && !planned_directory(parent,m,phase)) fail('更新链接遍历目录不存在');
  }
  let next = target(path,r.target);
  if (seen[next]) fail('更新链接循环');
  seen[next] = true;
  // A current parent symlink is never followed, even if another row replaces it.
  parents('/' + next,false);
  let prefix = '';
  let parts = split(next,'/'); pop(parts);
  for (let part in parts) {
   prefix += (length(prefix) ? '/' : '') + part;
   if (m.files[prefix]) fail('更新链接经过非目录');
  }
  if (m.files[next]) {
   r = m.files[next][phase];
   if (!r) fail('更新链接目标不存在');
  } else {
   let s = lstat('/' + next);
   if (!s) fail('更新链接目标不存在');
   if (s.type == 'directory' || s.type == 'file') return;
   if (s.type != 'link') fail('更新链接目标类型非法');
   r = info('/' + next);
  }
  if (r.kind != 'link') return;
  record(next,r,true);
  path = next;
 }
 fail('更新链接链过长');
}
function put(path, record, source) {
 parents(path,true);
 let tmp = path + '.cm2012-update';
 if (lstat(tmp)) fail('更新临时文件冲突');
 if (record.kind == 'link') {
  if (!symlink(record.target,tmp)) fail('无法写入链接');
 } else write(tmp,readfile(source),record.mode);
 if (!rename(tmp,path)) { unlink(tmp); fail('原子替换失败'); }
}
function manifest(directory) {
 let m;
 try { m = json(readfile(directory + '/update.json')); } catch(e) { fail('更新清单不可读'); }
 if (!exact(m,['format','files']) || type(m.format) != 'int' || m.format != 1 || type(m.files) != 'object' ||
     !length(keys(m.files)) || length(keys(m.files)) > policy.limits.files) fail('更新清单无效');
 for (let path, row in m.files) {
  if (!allowed(path)) fail('更新路径越界');
  if (!exact(row,['before','after'])) fail('更新记录非法');
  if (under(path,policy.preserve_existing_roots) && row.before != null) fail('增量更新必须保留现有配置');
  if (row.before != null) record(path,row.before,true);
  record(path,row.after,false);
 }
 return m;
}
function idle() {
 if (lstat('/etc/cm2012-transaction') || lstat('/etc/cm2012-proxy-transaction') ||
     lstat('/tmp/cm2012-wifi/pending') || lstat('/tmp/cm2012-proxy/update') ||
     lstat('/etc/cm2012-proxy/update-undo')) fail('网络或订阅事务未结束，拒绝更新');
}
function same_manifest(a,b) {
 if (length(keys(a.files)) != length(keys(b.files))) return false;
 for (let path, row in a.files) {
  let saved_row = b.files[path];
  if (!saved_row || !equal(row.before,saved_row.before) || !equal(row.after,saved_row.after)) return false;
 }
 return true;
}
function affects(m, pattern) {
 for (let path in keys(m.files)) if (match(path,pattern)) return true;
 return false;
}
function shared_runtime(m) {
 return affects(m,/(^|\/)cm2012-(state-lib|process-lib|runtime|network-lib|ipv4-lib|uci-diff)\.uc$/);
}
function service_alive(service) {
 let zero=sprintf('%c',0), processes=lsdir('/proc');
 if (!processes) fail('无法检查服务进程，拒绝替换文件');
 let commands=[];
 if (service=='cm2012-mihomo') commands=['/usr/bin/mihomo'+zero+'-d'+zero+'/etc/cm2012-proxy'+zero+'-f'+zero+'/etc/cm2012-proxy/active.json'+zero];
 if (service=='cm2012-proxy-guard') commands=['/bin/sh'+zero+'/usr/libexec/cm2012-proxy'+zero+'guard'+zero,'/usr/libexec/cm2012-proxy'+zero+'guard'+zero,'ucode'+zero+'/usr/libexec/cm2012-proxy-cli.uc'+zero+'guard'+zero,'/usr/bin/ucode'+zero+'/usr/libexec/cm2012-proxy-cli.uc'+zero+'guard'+zero];
 if (service=='cm2012-tailscale') commands=['/usr/sbin/tailscaled'+zero+'--config=/var/run/cm2012-tailscale/daemon.json'+zero+'--state=/etc/tailscale/tailscaled.state'+zero+'--statedir=/etc/tailscale'+zero+'--socket=/var/run/tailscale/tailscaled.sock'+zero+'--tun=tailscale0'+zero+'--port=41641'+zero+'--no-logs-no-support'+zero];
 if (service=='cm2012-ap') commands=['/bin/sh'+zero+'/usr/libexec/cm2012-wifi'+zero+'run'+zero,'/usr/libexec/cm2012-wifi'+zero+'run'+zero,'/usr/sbin/hostapd'+zero+'/tmp/cm2012-wifi/hostapd.conf'+zero,'/usr/sbin/wpa_supplicant'+zero+'-Dnl80211'+zero+'-iwlan0'+zero+'-c/tmp/cm2012-wifi/supplicant.conf'+zero];
 if (service=='cm2012-remote-guard') commands=['/bin/sh'+zero+'/usr/libexec/cm2012-remote'+zero+'watch'+zero,'/usr/libexec/cm2012-remote'+zero+'watch'+zero,'/bin/sh'+zero+'/usr/libexec/cm2012-remote'+zero+'drain-locked'+zero,'/usr/libexec/cm2012-remote'+zero+'drain-locked'+zero,'ucode'+zero+'/usr/libexec/cm2012-runtime.uc'+zero+'remote-drain'+zero,'/usr/bin/ucode'+zero+'/usr/libexec/cm2012-runtime.uc'+zero+'remote-drain'+zero];
 for (let pid in processes) {
  if (!match(pid,/^[1-9][0-9]*$/)) continue;
  let command=readfile('/proc/'+pid+'/cmdline');
  for (let expected in commands) if (command==expected) {
   let record=trim(readfile('/proc/'+pid+'/stat') || '');
   if (!match(record,/^[0-9]+ \(.*\) Z /)) return true;
  }
 }
 return false;
}
function maintenance(m) {
 if (!shared_runtime(m) && !affects(m,/(^|\/)cm2012-(wifi|ap|ipv6[^/]*|remote|remote-guard)$/)) return;
 if (lstat('/tmp/cm2012-wifi/ipv6.forward') ||
     system('test "$(uci -q get cm2012.settings.ipv6_mode || echo off)" = off') != 0)
  fail('请先关闭盒子 IPv6 并等待上联退出，再更新运行依赖');
 for (let service in ['cm2012-ap','cm2012-remote-guard'])
  if (lstat('/etc/init.d/'+service) && (system('/etc/init.d/'+service+' running >/dev/null 2>&1') == 0 || service_alive(service)))
   fail('请通过有线管理或串口先停止 AP 与远端守卫，再更新或撤销运行依赖');
}
function wait_stopped(service) {
 for (let attempt=0;attempt<50;attempt++) {
  if (!service_alive(service)) return;
  if (system('sleep 0.1') != 0) fail('无法等待服务进程退出');
 }
 fail('受影响服务进程尚未退出，保留文件和备份');
}
function stop_services(m,token) {
 let services=[];
 if (shared_runtime(m) || affects(m,/(^|\/)(cm2012-proxy[^/]*|cm2012-provider-cache[^/]*|cm2012-mihomo|mihomo|metacubexd)(\/|$)/))
  services=['cm2012-proxy-guard','cm2012-mihomo'];
 if (shared_runtime(m) || affects(m,/(^|\/)(cm2012-tailscale[^/]*|tailscale|tailscaled)(\/|$)/)) push(services,'cm2012-tailscale');
 for (let service in services) {
  if (!lstat('/etc/init.d/'+service)) continue;
  let prefix='CM2012_NETWORK_UPDATE_LOCK=1 CM2012_NETWORK_UPDATE_TOKEN='+token+' ';
  if (service=='cm2012-mihomo' && system(prefix+'/usr/libexec/cm2012-proxy suspend >/dev/null 2>&1') != 0)
   fail('无法撤销代理接管，保留文件和备份');
  if (service=='cm2012-tailscale' && system(prefix+'/usr/libexec/cm2012-tailscale clear >/dev/null 2>&1') != 0)
   fail('无法撤销 Tailscale 规则，保留文件和备份');
  if (system(prefix+'/etc/init.d/'+service+' stop >/dev/null 2>&1') != 0)
   fail('无法停止受影响服务，保留文件和备份');
  wait_stopped(service);
 }
}
function verify(m,directory,rollback) {
 for (let path,row in m.files) {
  parents('/' + path,false);
  if (lstat('/' + path + '.cm2012-update')) fail('更新临时文件冲突，请先检查中断原因：' + path);
  let current = info('/' + path);
  // Check the complete future view before any backup, service stop or file write.
  let future = rollback ? row.before : row.after;
  if (future?.kind == 'link') chain(path,future,m,rollback ? 'before' : 'after');
  if (rollback) {
   if (!equal(current,row.before) && !equal(current,row.after)) fail('文件已有后续修改，撤销前请手动处理：' + path);
   if (row.before?.kind == 'file' && sha256(readfile(saved + '/backup/' + path) || '') != row.before.sha256)
    fail('备份文件损坏，拒绝撤销：' + path);
  } else {
   if (!equal(current,row.before)) fail('目标文件与增量基线不同：' + path);
   if (!equal(info(directory + '/payload/' + path),row.after)) fail('增量负载损坏：' + path);
  }
 }
}

if (trim(readfile('/etc/cm2012-internal-root') || '') != 'CM2012_INTERNAL_OPENWRT25') fail('目标不是已安装的 CM201-2');
if (!base || !match(base,/^\/tmp\/cm2012-build-[a-z0-9]+$/)) fail('仅允许本次 RAM 作业目录');
if (!(action in ['check','install','rollback'])) fail('只支持 check/install/rollback');
try { policy = json(readfile(base + '/update-policy.json')); } catch(e) { fail('更新政策不可读'); }
if (policy?.version != 1) fail('更新政策版本非法');
idle();
// Self-contained copy of the shared writer protocol; exercised by the same contract.
function valid(owner,token) {
 return !!match(owner || '',/^(network|tailscale|proxy|update|ipv6|remote)$/) &&
        !!match(token || '',/^[a-f0-9-]{36}$/);
}
function writer_factory(io) {
 const path='/tmp/cm2012-wifi/apply.lock';
 function record() {try {return json(io.read(path+'/owner') || 'null');}catch(error){return null;}}
 function held_by(owner,token) {
  let current=record();
  return valid(owner,token) && current?.owner==owner && current?.token==token;
 }
 function release(handle) {
  if (!handle || !held_by(handle.owner,handle.token)) return false;
  let entries=io.list(path);
  if (!entries || length(entries)!=1 || entries[0]!='owner') return false;
  return io.unlink(path+'/owner') && io.rmdir(path);
 }
 function acquire(owner,token) {
  if (!valid(owner,token)) return null;
  io.mkdir('/tmp/cm2012-wifi');
  if (!io.mkdir(path)) return null;
  let handle={owner,token};
  try {io.write(path+'/owner',sprintf('%J',handle));}
  catch(error) {io.unlink(path+'/owner');io.rmdir(path);die(error?.message || 'Lock publication failed');}
  return handle;
 }
 function inherited(token) {return held_by('update',token);}
 function delegated(token) {let current=record();return !!current && valid(current.owner,token) && current.token==token;}
 return {acquire,release,held_by,inherited,delegated};
}
const writer=writer_factory({read:readfile,list:lsdir,unlink,rmdir,
 mkdir:function(p){return mkdir(p,0700);},write:function(p,v){write(p,v,0600);}});
let writer_handle=null;
let locked=false;
if (action != 'check') {
 mkdir('/tmp/cm2012-wifi',0700);
 writer_handle=writer.acquire('update',trim(readfile('/proc/sys/kernel/random/uuid') || ''));
 if (!writer_handle) fail('网络配置操作忙，拒绝安装');
 locked=true;
}
try {
idle();
if (action == 'rollback') {
 let m = manifest(saved);
 if (!same_manifest(manifest(base),m)) fail('输入清单与当前回退槽不匹配');
 if (!lstat(saved + '/prepared')) fail('备份尚未完成，不能自动撤销');
 if (m.files['usr/libexec/cm2012-wifi'] && (lstat('/tmp/cm2012-wifi/ipv6.forward') ||
     system('test "$(uci -q get cm2012.settings.ipv6_mode || echo off)" = off') != 0))
  fail('请先关闭盒子 IPv6 并等待上联退出，再撤销程序文件');
 verify(m,saved,true);
 maintenance(m);stop_services(m,writer_handle.token);
 for (let path,row in m.files) {
  if (equal(info('/' + path),row.before)) continue;
  if (!row.before) { if (!unlink('/' + path)) fail('移除更新文件失败'); }
  else put('/' + path,row.before,saved + '/backup/' + path);
 }
 write(saved + '/rolled-back','1\n',0600);
 system('sync');
 print('网络增量已撤销；备份保留在 ' + saved + '\n');
 if (shared_runtime(m) || affects(m,/(^|\/)cm2012-(wifi|ap)$/))
  print('程序文件已恢复；请在释放更新锁后启动 AP/远端守卫并核对运行态，或在维护窗口重启设备。\n');
} else {
 let m = manifest(base);
 verify(m,base,false);
 if (action == 'check') { print('CM2012_NETWORK_UPDATE_CHECK_OK\n'); exit(0); }
 if (lstat(saved)) fail('已有增量备份，请先处理上一轮更新');
 maintenance(m);stop_services(m,writer_handle.token);
 if (!mkdir(saved,0700)) fail('无法创建持久备份');
 write(saved + '/update.json',sprintf('%J',m),0600);
 for (let path,row in m.files) {
  if (row.before?.kind == 'file') {
   parents(saved + '/backup/' + path,true);
   write(saved + '/backup/' + path,readfile('/' + path),0600);
  }
 }
 system('sync');
 write(saved + '/prepared','1\n',0600); system('sync');
 for (let path,row in m.files) put('/' + path,row.after,base + '/payload/' + path);
 write(saved + '/installed','1\n',0600); system('sync');
 print('CM2012_NETWORK_UPDATE_INSTALLED_DISABLED\n');
}
} catch(e) {
 if (locked) writer.release(writer_handle);
 die(e);
}
if (locked && !writer.release(writer_handle)) fail('无法释放安装锁');
if (action == 'install' && lstat('/etc/init.d/cm2012-proxy-guard')) {
 if (system('/etc/init.d/cm2012-proxy-guard start >/dev/null 2>&1') != 0)
  fail('文件已安装，守卫未能启动；请保持代理停用并修复');
}
if (action != 'check' && lstat('/etc/init.d/rpcd') && system('/etc/init.d/rpcd restart >/dev/null 2>&1') != 0)
 fail('文件操作已完成，rpcd 重启失败；请保持扩展停用并检查服务');
