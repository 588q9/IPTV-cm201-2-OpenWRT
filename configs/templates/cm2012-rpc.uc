'use strict';
import { readfile, open, mkdir, chmod, popen, lsdir, rmdir, rename, unlink } from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';
import { sha256 } from 'digest';

const pending = '/tmp/cm2012-wifi/pending';
const wireless = loadfile('/usr/libexec/cm2012-wireless-lib.uc')();
const network = loadfile('/usr/libexec/cm2012-network-lib.uc')();
const journal = '/etc/cm2012-transaction';
const writer_lock = '/tmp/cm2012-wifi/apply.lock';
const state_module=loadfile('/usr/libexec/cm2012-state-lib.uc')();
let writer_handle=null;
function write(path, value) {
 state_module.atomic_write({open,chmod,rename,unlink},path,value);
}
const writer=state_module.create({read:readfile,write,list:lsdir,rmdir,unlink,
 mkdir:function(p){return mkdir(p,0700);}});
function release_writer() {
 if (!writer_handle) return true;
 if (!writer.release(writer_handle)) return false;
 writer_handle=null;return true;
}
function abort_error(message) {
 if (!release_writer()) return {error:message+' 无法释放网络写入锁，事务记录已保留。'};
 if (system('/usr/libexec/cm2012-network abort') != 0)
  return {error:message + ' 恢复失败，事务记录已保留，请修复后重试恢复。'};
 return {error:message + ' 已恢复全部配置。'};
}
function load_configs(c) {
 for (let config in ['cm2012','network','dhcp','firewall']) if (!c.load(config)) return false;
 return true;
}
function control(command) {
 let f = popen('/usr/libexec/cm2012-wpa-control ' + command + ' 2>/dev/null');
 if (!f) return '';
 let value = f.read('all'); f.close(); return value;
}
function valid_text(value, min, max) {
 return type(value) == 'string' && length(value) >= min && length(value) <= max &&
  index(value, '\u0000') < 0 && !match(value, /[[:cntrl:]]/);
}
function token_ok(token) {
 return type(token) == 'string' && match(token, /^[a-f0-9-]{36}$/) &&
  trim(readfile(pending + '/token') || '') == token && trim(readfile(journal + '/token') || '') == token;
}
function route_status(c,b) {
 let result = [], routes = network.routes(c), table = readfile('/proc/net/route') || '';
 for (let r in routes) {
  let status = b.call('network.interface.' + r.interface,'status',{}) || {};
  push(result,{ target: r.target, interface: r.interface, metric: r.metric,
   state: r.enabled != '1' ? 'disabled' : !status.up ? 'inactive' :
    network.installed(r,status.l3_device || status.device,table) ? 'installed' : 'not-installed' });
 }
 return result;
}
function ip_output(args) {
 let f = popen('/sbin/ip ' + args + ' 2>/dev/null');
 if (!f) return '';
 let value = f.read('all');
 f.close();
 return value || '';
}
function kernel_routed(device,address,gateway) {
 // Only a project device and validated IPv6 literals reach this function.
 let ready = false;
 for (let line in split(ip_output('-o -6 addr show dev ' + device + ' scope global'),'\n')) {
  let addr = match(line,/ inet6 ([a-f0-9:]+)\//i);
  if (addr && addr[1] == address && !match(line,/ (tentative|deprecated|dadfailed)( |$)/)) ready = true;
 }
 if (!ready) return false;
 let route = ip_output('-6 route get 2000::1 from ' + address);
 let via = match(route,/ via ([a-f0-9:]+) +dev ([a-z0-9_-]+)( |\n|$)/i);
 return via && via[1] == gateway && via[2] == device;
}
function ipv6_status(c,b) {
 let mode=network.ipv6_mode(c);
 let selection=network.ipv6_selection(mode,c.get('cm2012','settings','uplink') || 'ethernet',
  c.get('cm2012','settings','eth_role') || 'wan');
 let parent={}, child={}, lan={};
 if ((mode=='uplink' || mode=='direct') && selection.child) {
  selection.owned=c.get('network',selection.child,'cm2012_ipv6')=='1';
  selection.blocked=readfile('/tmp/cm2012-wifi/ipv6.blocked')!=null;
  parent=b.call('network.interface.'+selection.parent,'status',{}) || {};
  child=b.call('network.interface.'+selection.child,'status',{}) || {};
  if (mode=='direct') {
   selection.proxy_active=!c.load('cm2012_proxy') || c.get('cm2012_proxy','settings','enabled')!='0';
   lan=b.call('network.interface.lan','status',{}) || {};
   let ready={};try {ready=json(readfile('/tmp/cm2012-wifi/ipv6.direct') || '{}');} catch(e) {}
   let pool=network.ipv6_pool(selection,child,lan);
   selection.direct_ready=pool && ready.generation==sha256(readfile('/etc/config/cm2012') || '') &&
    ready.prefix==pool.address+'/62' && c.get('dhcp','lan','ra')=='server';
  }
 }
 return network.ipv6_status(selection,parent,child,kernel_routed,lan);
}
return { cm2012: {
 status: { call: function() {
  let c = cursor(), b = connect();
  if (!load_configs(c)) return {error:'无法读取网络配置。'};
  let sta = {};
  for (let line in split(control('STATUS'), '\n')) {
   let m = match(line, /^(wpa_state|ssid|freq)=(.*)$/);
   if (m) sta[m[1]] = m[2];
  }
  return {
   config: { ssid: c.get('cm2012', 'ap', 'ssid'), enabled: c.get('cm2012', 'ap', 'enabled'),
    channel: c.get('cm2012', 'ap', 'channel'), uplink: c.get('cm2012', 'settings', 'uplink'),
    upstream_ssid: c.get('cm2012', 'sta', 'ssid'),
    eth_role: c.get('cm2012','settings','eth_role') || 'wan',
    allow_upstream: c.get('cm2012','settings','allow_upstream') || '0',
    upstream_sources: c.get('cm2012','settings','upstream_sources') || [],
    routes: network.routes(c) },
   ap: b.call('hostapd.ap0', 'get_status', {}) || {}, clients: b.call('hostapd.ap0', 'get_clients', {}) || {},
   ethernet: b.call('network.interface.wan', 'status', {}) || {},
   lan: b.call('network.interface.lan','status',{}) || {},
   bridge_members: lsdir('/sys/class/net/br-lan/brif') || [],
   route_status: route_status(c,b),
   ipv6: ipv6_status(c,b),
   wireless: b.call('network.interface.wwan', 'status', {}) || {}, sta,
   pending: !!readfile(pending + '/token'),
   pending_token: trim(readfile(pending + '/token') || '')
  };
 } },
 scan: { call: function() {
  let result = control('SCAN_RESULTS');
  control('SCAN');
  let networks = [];
  for (let line in split(result, '\n')) {
   let fields = split(line, '\t');
   if (length(fields) >= 5 && match(fields[0], /^[a-fA-F0-9:]{17}$/))
    push(networks, { bssid: fields[0], frequency: fields[1], signal: fields[2], security: fields[3], ssid: wireless.decode_ssid(join('\t', slice(fields, 4))) });
  }
  return { networks };
 } },
 apply: { args: { ssid: '', key: '', channel: '', enabled: '', uplink: '', upstream_ssid: '', upstream_key: '',
   eth_role: '', allow_upstream: '', routes_json: '', upstream_sources_json: '', ipv6_mode: '' }, call: function(request) {
  let a = request.args, c = cursor();
  if (!load_configs(c)) return {error:'无法读取网络配置，未应用更改。'};
  let apkey = a.key || c.get('cm2012', 'ap', 'key');
  let stakey = a.upstream_key || c.get('cm2012', 'sta', 'key');
  // Missing new arguments from an older client preserve existing settings.
  let cfg = network.validate({ eth_role: a.eth_role || c.get('cm2012','settings','eth_role') || 'wan',
   uplink: a.uplink, allow_upstream: a.allow_upstream || c.get('cm2012','settings','allow_upstream') || '0',
   ipv6_mode: index(keys(a),'ipv6_mode') >= 0 ? a.ipv6_mode : network.ipv6_mode(c),
   routes_json: a.routes_json || sprintf('%J', network.routes(c)),
   upstream_sources_json: a.upstream_sources_json || sprintf('%J', c.get('cm2012','settings','upstream_sources') || []) });
  if (cfg.error) return cfg;
  let channels = ['1','2','3','4','5','6','7','8','9','10','11','12','13','36','40','44','48','149','153','157','161','165'];
  if (!valid_text(a.ssid, 1, 32) || !valid_text(apkey, 8, 63) || !(a.channel in channels) ||
      !(a.enabled in ['0','1']) || !(a.uplink in ['ethernet','wifi']) ||
      !valid_text(a.upstream_ssid, 0, 32) ||
      (stakey && !valid_text(stakey, 8, 63)) ||
      (a.uplink == 'wifi' && (!valid_text(a.upstream_ssid, 1, 32) || !valid_text(stakey, 8, 63))))
   return { error: '参数无效：SSID 最多 32 字节，WPA2 密码 8–63 字节，禁止控制字符。' };
  // 每次申请独占锁；拒绝覆盖尚未确认的事务。
  mkdir('/tmp/cm2012-wifi', 0700);
  let token=trim(readfile('/proc/sys/kernel/random/uuid') || '');
  let handle=writer.acquire('network',token);
  if (!handle) return {error:'网络配置操作忙，请稍后重试。'};
  writer_handle=handle;
  // 与代理、Tailscale 共用短锁；持久事务建立后由 journal/pending 接管互斥。
  if (lsdir('/etc/cm2012-proxy-transaction') != null || lsdir(journal) != null || !mkdir(pending,0700)) {
   release_writer();
   return {error:'已有网络或代理设置等待确认或恢复。'};
  }
  if (!match(token, /^[a-f0-9-]{36}$/) || system('/usr/libexec/cm2012-network prepare ' + token) != 0) {
   system('rm -rf /tmp/cm2012-wifi/pending');release_writer();return { error: '无法备份配置，未应用更改。' };
  }
  let rendered = network.configure(c,cfg);
  if (rendered.error) return abort_error(rendered.error);
  try {
   write(pending + '/token', token);
   let changes = [ ['ap','ssid',a.ssid], ['ap','key',apkey], ['ap','enabled',a.enabled],
    ['ap','channel',a.channel], ['settings','uplink',a.uplink],
    ['sta','ssid',a.upstream_ssid], ['sta','key',stakey || ''] ];
   for (let change in changes) if (!c.set('cm2012',change[0],change[1],change[2]))
    return abort_error('配置写入失败。');
   if (!c.commit('cm2012') || !c.commit('network') || !c.commit('dhcp') || !c.commit('firewall'))
    return abort_error('配置提交失败。');
   if (!chmod('/etc/config/cm2012',0600)) return abort_error('无法设置配置权限。');
   if (system('/usr/libexec/cm2012-network snapshot') != 0) return abort_error('无法记录已应用配置。');
   if (!release_writer()) return abort_error('无法释放配置写入锁。');
   if (system('/usr/libexec/cm2012-network transaction </dev/null >/tmp/cm2012-wifi/transaction.log 2>&1 &') != 0)
    return abort_error('无法启动配置事务。');
  } catch (e) { return abort_error('无法保存配置事务。'); }
  return { token, timeout: 90 };
 } },
 confirm: { args: { token: '' }, call: function(request) {
  if (!token_ok(request.args.token)) return { error: '事务令牌无效' };
  let ready = trim(readfile(pending + '/ready') || '');
  if (!ready || ready != trim(readfile('/tmp/cm2012-wifi/ready') || '') ||
      system('/usr/libexec/cm2012-network ready') != 0)
   return { error: '无线服务或上联尚未就绪，不能确认。' };
  if (system('/usr/libexec/cm2012-network confirm ' + request.args.token) != 0)
   return { error: '事务已进入回滚，不能确认。' };
  return { confirmed: true };
 } },
 rollback: { args: { token: '' }, call: function(request) {
  if (!token_ok(request.args.token)) return { error: '事务令牌无效' };
  if (system('/usr/libexec/cm2012-network request-rollback') != 0)
   return { error: '事务已确认或正在结束，不能回滚。' };
  return { rollback: true };
 } }
} };
