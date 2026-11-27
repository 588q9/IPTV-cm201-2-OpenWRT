'use strict';
const address=loadfile('/usr/libexec/cm2012-ipv4-lib.uc')();
const diff=loadfile('/usr/libexec/cm2012-uci-diff.uc')();
const ipv4=address.ipv4,cidr=address.cidr,subnet=address.subnet,installed=address.installed;
const project_forward=diff.project_forward,restore_diff=diff.restore_diff,section_key=diff.section_key;
// Keep validation and UCI rendering independent of RPC and service execution.
function member(values, value) { return index(values, value) >= 0; }
function list(value) { return type(value) == 'array' ? value : value ? [value] : []; }
function validate(a) {
 let mode = member(keys(a),'ipv6_mode') ? a.ipv6_mode : 'off';
 if (member(['direct','proxy'],mode)) return {error:'当前版本只支持关闭 IPv6 或启用盒子自身的 IPv6。'};
 if (!member(['off','uplink'],mode)) return {error:'IPv6 模式无效。'};
 let routes, sources;
 try { routes = json(a.routes_json || '[]'); sources = json(a.upstream_sources_json || '[]'); }
 catch (e) { return { error: '路由和来源网段格式无效。' }; }
 if (!member(['wan','lan'], a.eth_role) || !member(['ethernet','wifi'], a.uplink) ||
     (a.eth_role == 'lan' && a.uplink != 'wifi') || !member(['0','1'], a.allow_upstream) ||
     type(routes) != 'array' || length(routes) > 32 || type(sources) != 'array' || length(sources) > 16)
  return { error: '网口角色、上联或路由参数无效；LAN 模式必须使用无线上联。' };
 let clean = [], seen = [];
 for (let i = 0; i < length(routes); i++) {
  let r = routes[i];
  if (type(r) != 'object' || !cidr(r.target) || type(r.gateway) != 'string' ||
      (r.gateway != '' && (ipv4(r.gateway) == null || ipv4(r.gateway) == 0 || ipv4(r.gateway) >= 3758096384)) ||
      !member(['lan','wan','wwan'], r.interface) || type(r.metric) != 'string' ||
      !match(r.metric, /^(0|[1-9][0-9]{0,4})$/) || int(r.metric) > 65535 || !member(['0','1'], r.enabled))
   return { error: '静态路由需要规范 IPv4 CIDR、下一跳、逻辑接口及 0–65535 的 metric；不支持额外默认路由。' };
  let key = r.target + ':' + r.interface + ':' + r.metric;
  if (member(seen, key)) return { error: '静态路由重复。' };
  push(seen, key);
  push(clean, { target: r.target, gateway: r.gateway, interface: r.interface, metric: r.metric, enabled: r.enabled });
 }
 seen = [];
 for (let i = 0; i < length(sources); i++) {
  if (!cidr(sources[i]) || member(seen, sources[i])) return { error: '上游来源必须是互不重复的规范 IPv4 CIDR。' };
  push(seen, sources[i]);
 }
 if (a.allow_upstream == '1' && !length(sources)) return { error: '允许上游访问时必须指定来源网段。' };
 return { eth_role: a.eth_role, uplink: a.uplink, ipv6_mode: mode, allow_upstream: a.allow_upstream, routes: clean, sources };
}
function set(c, config, section, option, value) {
 let ok = value == null ? c.set(config,section,option) : c.set(config,section,option,value);
 if (!ok) die('UCI write failed: ' + config + '.' + section);
}
function remove(c, config, section, option) {
 // Missing options are idempotent; actual mutation failures are not.
 let present = option == null ? c.get(config,section) : c.get(config,section,option);
 if (present == null) return;
 let ok = option == null ? c.delete(config,section) : c.delete(config,section,option);
 if (!ok) die('UCI delete failed: ' + config + '.' + section);
}
function available(c, config, prefix) {
 let n = 0;
 while (c.get(config, prefix + n)) n++;
 return prefix + n;
}
function sync_owned(c, config, section_type, prefix, wanted, identity, owner) {
 let existing = [], used = [];
 c.foreach(config,section_type,function(s) { if (s[owner || 'cm2012'] == '1') push(existing,s); });
 for (let i = 0; i < length(wanted); i++) {
  let item = wanted[i], name = null;
  for (let j = 0; j < length(existing); j++) {
   let old = existing[j], same = !member(used,old['.name']);
   for (let k = 0; k < length(identity); k++) if (old[identity[k]] != item[identity[k]]) same = false;
   if (same) { name = old['.name']; break; }
  }
  if (!name) { name = available(c,config,prefix); set(c,config,name,section_type); }
  push(used,name);
  let options = keys(item);
  for (let k = 0; k < length(options); k++) {
   let option = options[k];
   if (item[option] == null) remove(c,config,name,option);
   else set(c,config,name,option,item[option]);
  }
 }
 for (let i = 0; i < length(existing); i++) if (!member(used,existing[i]['.name'])) remove(c,config,existing[i]['.name']);
}
function routes(c) {
 let result = [];
 c.foreach('network', 'route', function(s) {
  if (s.cm2012 == '1') push(result, { target: s.target, gateway: s.gateway || '',
   interface: s.interface, metric: s.metric || '0', enabled: s.disabled == '1' ? '0' : '1' });
 });
 return result;
}
function ipv6_mode(c) {
 let stored = c.get('cm2012','settings','ipv6_mode');
 return stored == null ? 'off' : stored;
}
function ipv6_selection(mode, uplink, role) {
 if (uplink == 'wifi') return {mode, parent:'wwan', child:'wwan6', device:'wlan0'};
 if (uplink == 'ethernet' && role == 'wan') return {mode, parent:'wan', child:'wan6', device:'eth0'};
 return {mode};
}
function ipv6_conflict(c, selection, lan) {
 let parent = selection.parent, child = selection.child, device = selection.device;
 let existing = c.get('network',child);
 if (existing && (existing != 'interface' || c.get('network',child,'cm2012_ipv6') != '1'))
  return '所选上联已有自定义 WAN6，无法接管。';
 if (c.get('network',parent) != 'interface' || (parent == 'wwan' && c.get('network',parent,'device') != device))
  return '所选上联的接口配置与项目拓扑冲突。';
 let occupied = false;
 c.foreach('network',null,function(s) {
  let name = s['.name'], kind = s['.type'], link = s.device || s.ifname;
  if (kind == 'interface' && name != child &&
      (name == parent || name == 'lan' || member([device,lan,'@' + parent,'@lan'],link)) &&
      (s.proto == 'dhcpv6' || s.ip6addr || s.ip6prefix || int(s.ip6assign || 0) > 0 || (s.ipv6 && s.ipv6 != '0')))
   occupied = true;
  if (kind == 'route6' && member([parent,child],s.interface) && member(['::','::/0','default'],s.target)) occupied = true;
 });
 if (occupied) return '所选上联或 LAN 存在自定义 IPv6 地址、前缀或默认路由。';
 c.foreach('dhcp','dhcp',function(s) {
  let link = s.interface || s['.name'];
  if (s.ignore == '1' || !member(['lan',lan,parent,child,device],link)) return;
  if ((s.ra && s.ra != 'disabled') || (s.dhcpv6 && s.dhcpv6 != 'disabled') || (s.ndp && s.ndp != 'disabled')) occupied = true;
 });
 if (occupied) return '所选上联或 LAN 已启用自定义 IPv6 公告、DHCPv6 或 NDP。';
 let zones = [], forwards = [];
 c.foreach('firewall','defaults',function(s) { if (s.disable_ipv6 == '1') occupied = true; });
 c.foreach('firewall','zone',function(s) {
  if (member(list(s.network),parent) || member(list(s.network),child) || member(list(s.device),device)) push(zones,s.name);
 });
 c.foreach('firewall','forwarding',function(s) {
  if (!s['.anonymous'] || !project_forward(s)) return;
  if (member(forwards,s.dest)) occupied = true;
  push(forwards,s.dest);
 });
 c.foreach('firewall',null,function(s) {
  if (s.cm2012_ipv6 == '1' || s.family == 'ipv4' || s.enabled == '0' || project_forward(s) ||
      (s.device && s.device != device && s.device != lan)) return;
  let kind = s['.type'], from_uplink = member(zones,s.src) || s.src == '*';
  let lan_to_uplink = (s.src == 'lan' || s.src == '*') && (member(zones,s.dest) || s.dest == '*');
  if ((kind == 'forwarding' && lan_to_uplink) ||
      (kind == 'rule' && s.target == 'ACCEPT' && (lan_to_uplink || (from_uplink && (!s.dest || s.dest == 'lan'))))) occupied = true;
 });
 return occupied ? '已有防火墙设置与所选 IPv6 上联冲突。' : null;
}
function configure_ipv6(c, selection) {
 let mode = selection.mode, wanted = [];
 if (mode == 'uplink') {
  let child = selection.child;
  set(c,'network',child,'interface');
  let options = {cm2012_ipv6:'1',proto:'dhcpv6',device:'@' + selection.parent,auto:'0',delegate:'0',
    reqaddress:'try',reqprefix:'auto',dynamic:'0',fakeroutes:'0',sourcefilter:'0',peerdns:'0'};
  let names = keys(options);
  for (let i = 0; i < length(names); i++) set(c,'network',child,names[i],options[names[i]]);
  c.foreach('firewall','forwarding',function(s) {
   if (project_forward(s) && s.family == null) {
    set(c,'firewall',s['.name'],'family','ipv4');
    set(c,'firewall',s['.name'],'cm2012_ipv6','1');
   }
  });
  wanted = [
   {name:'CM2012 IPv6 DHCP reply',proto:'udp',src_port:'547',dest_port:'546',target:'ACCEPT'},
   {name:'CM2012 IPv6 control',proto:'icmp',target:'ACCEPT',icmp_type:[
    'destination-unreachable','packet-too-big','time-exceeded','parameter-problem','echo-reply',
    '130','router-advertisement','neighbour-solicitation','neighbour-advertisement']},
   {name:'CM2012 IPv6 uplink input deny',proto:'all',target:'REJECT'}
  ];
  for (let i = 0; i < length(wanted); i++) {
   wanted[i].cm2012_ipv6 = '1';
   wanted[i].family = 'ipv6';
   wanted[i].src = '*';
   wanted[i].device = selection.device;
   wanted[i].direction = 'in';
  }
 }
 set(c,'cm2012','settings','ipv6_mode',mode);
 sync_owned(c,'firewall','rule','cm2012_uplink6_',wanted,['name'],'cm2012_ipv6');
}
function preferred_global(item) {
 return item && type(item.address) == 'string' && match(item.address,/^[23][a-fA-F0-9]{3}:[a-fA-F0-9:]+$/) &&
  (item.valid == null || item.valid > 0) && (item.preferred == null || item.preferred > 0);
}
function ipv6_status(selection, parent, child, routed) {
 let mode = selection.mode;
 let result = {mode:member(['off','uplink','direct','proxy'],mode) ? mode : 'off',
  state:'off',uplink:'',pd_length:null,reason:''};
 if (mode == 'off') return result;
 if (mode != 'uplink' || !selection.child || !selection.owned || selection.blocked) {
  result.state = 'blocked'; result.reason = 'IPv6 配置或上联防护未就绪。'; return result;
 }
 result.state = 'waiting_uplink'; result.reason = '等待所选上联的 IPv6 地址和默认路由。';
 if (!parent.up || parent.l3_device != selection.device || !child.up || child.proto != 'dhcpv6' ||
     child.l3_device != selection.device) return result;
 result.uplink = selection.child;
 let prefixes = child['ipv6-prefix'] || [], addresses = child['ipv6-address'] || [], routes = child.route || [];
 for (let i = 0; i < length(prefixes); i++) {
  let p = prefixes[i];
  if (preferred_global(p) && type(p.mask) == 'int' && p.mask > 0 && p.mask <= 128 &&
      (result.pd_length == null || p.mask < result.pd_length)) result.pd_length = p.mask;
 }
 for (let i = 0; i < length(routes); i++) {
  let r = routes[i];
  if (r.target != '::' || r.mask != 0 || type(r.nexthop) != 'string' || !match(r.nexthop,/^fe[89ab][a-f0-9]:[a-f0-9:]+$/i)) continue;
  for (let j = 0; j < length(addresses); j++) {
   let a = addresses[j];
   if (preferred_global(a) && routed(selection.device,a.address,r.nexthop)) {
    result.state = 'uplink'; result.reason = ''; return result;
   }
  }
 }
 return result;
}
function configure(c, cfg) {
 try {
 let configs = ['cm2012','network','dhcp','firewall'];
 for (let i = 0; i < length(configs); i++) if (!c.load(configs[i])) die('UCI read failed: ' + configs[i]);
 let address = c.get('network','lan','ipaddr');
 if (type(address) == 'array') address = address[0];
 let destination = subnet(address, c.get('network','lan','netmask'));
 if (!destination) return { error: '当前 LAN 地址无效，不能修改网络。' };
 let bridge = c.get('network','cm2012_bridge');
 if (bridge && c.get('network','cm2012_bridge','cm2012') != '1') return { error: '项目桥接配置名称已被其他配置占用。' };
 let selection = ipv6_selection(cfg.ipv6_mode,cfg.uplink,cfg.eth_role);
 if (selection.mode == 'uplink') {
  let conflict = ipv6_conflict(c,selection,cfg.eth_role == 'lan' ? 'br-lan' : 'ap0');
  if (conflict) return {error:conflict};
 }
 configure_ipv6(c,selection);
 set(c,'cm2012','settings','eth_role',cfg.eth_role);
 set(c,'cm2012','settings','allow_upstream',cfg.allow_upstream);
 if (length(cfg.sources)) set(c,'cm2012','settings','upstream_sources',cfg.sources);
 else remove(c,'cm2012','settings','upstream_sources');
 set(c,'network','lan','device',cfg.eth_role == 'lan' ? 'br-lan' : 'ap0');
 if (cfg.eth_role == 'lan') {
  remove(c,'network','wan','device');
  set(c,'network','cm2012_bridge','device');
  set(c,'network','cm2012_bridge','name','br-lan');
  set(c,'network','cm2012_bridge','type','bridge');
  set(c,'network','cm2012_bridge','cm2012','1');
  set(c,'network','cm2012_bridge','bridge_empty','1');
  set(c,'network','cm2012_bridge','ports',['eth0','ap0']);
 } else {
  set(c,'network','wan','device','eth0');
  if (bridge) remove(c,'network','cm2012_bridge');
 }
 let destinations = [destination], wanted_routes = [];
 for (let i = 0; i < length(cfg.routes); i++) {
  let r = cfg.routes[i];
  push(wanted_routes,{cm2012:'1',target:r.target,interface:r.interface,metric:r.metric,
   disabled:r.enabled == '1' ? '0' : '1',gateway:r.gateway || null});
  if (r.enabled == '1' && r.interface == 'lan' && !member(destinations,r.target)) push(destinations,r.target);
 }
 sync_owned(c,'network','route','cm2012_route_',wanted_routes,['target','interface']);
 let wanted_rules = [];
 let upper = cfg.uplink == 'wifi' ? 'wwan' : 'wan', zone_name = null;
 c.foreach('firewall','zone',function(s) {
  // Anonymous UCI cfg names change after edits. Keep an explicit identity.
  if (!s.cm2012_zone_id) set(c,'firewall',s['.name'],'cm2012_zone_id',s.name);
  let exclusions = list(s.masq_dest), previous = list(s.cm2012_masq_exempt), remaining = [];
  for (let i = 0; i < length(exclusions); i++) if (!member(previous,exclusions[i])) push(remaining,exclusions[i]);
  let added = [];
  if (member(list(s.network),upper)) {
   zone_name = s.name;
   if (cfg.allow_upstream == '1') for (let i = 0; i < length(cfg.sources); i++) {
    let exemption = '!' + cfg.sources[i];
    if (!member(remaining,exemption)) { push(remaining,exemption); push(added,exemption); }
   }
  }
  if (length(remaining)) set(c,'firewall',s['.name'],'masq_dest',remaining);
  else remove(c,'firewall',s['.name'],'masq_dest');
  if (length(added)) set(c,'firewall',s['.name'],'cm2012_masq_exempt',added);
  else remove(c,'firewall',s['.name'],'cm2012_masq_exempt');
 });
 if (cfg.allow_upstream == '1') {
  if (!zone_name) return { error: '找不到所选上联的防火墙区域。' };
  for (let i = 0; i < length(cfg.sources); i++) for (let j = 0; j < length(destinations); j++) {
   push(wanted_rules,{cm2012:'1',name:'CM2012 upstream routing',src:zone_name,dest:'lan',
    src_ip:cfg.sources[i],dest_ip:destinations[j],family:'ipv4',proto:'all',target:'ACCEPT'});
  }
 }
 sync_owned(c,'firewall','rule','cm2012_forward_',wanted_rules,['src','dest','src_ip','dest_ip']);
 return {};
 } catch (e) { return {error:'网络配置写入失败。'}; }
}
return { validate, configure, routes, subnet, installed, restore_diff, section_key, ipv6_mode, ipv6_selection, ipv6_status };
