// Execute the complete staged RPC with real UCI lists and isolated writer state.
import {cursor} from 'uci';
let root=ARGV[0];
if(!match(root,/^\/tmp\/cm2012-build-[a-z0-9]+$/))die('Private RAM job required');
let rpc=loadfile(root+'/cm2012-tailscale-rpc.uc')().cm2012_tailscale;
for(let lists in [{sources:[],ports:[]},{sources:['100.80.0.2/32'],ports:['22']},{sources:[],ports:[]}]) {
 let result=rpc.apply.call({args:{enabled:'0',allowed_sources_json:sprintf('%J',lists.sources),management_ports_json:sprintf('%J',lists.ports)}});
 if(!result?.saved)die('Native Tailscale RPC failed to save list transition');
 let c=cursor(root+'/config',root+'/saved');
 if(!c.load('cm2012_tailscale'))die('Committed test configuration unavailable');
 for(let field in ['allowed_sources','management_ports']) {
  let wanted=field=='allowed_sources'?lists.sources:lists.ports,value=c.get('cm2012_tailscale','main',field);
  if(length(wanted)?sprintf('%J',value)!=sprintf('%J',wanted):value!=null)die('Native UCI list persistence mismatch');
 }
}
print('NATIVE_TAILSCALE_RPC_LISTS_OK\n');
