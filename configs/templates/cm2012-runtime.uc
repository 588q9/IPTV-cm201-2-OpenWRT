'use strict';
import { readfile, open, mkdir, lsdir, rmdir, chmod, rename, unlink } from 'fs';
const state=loadfile('/usr/libexec/cm2012-state-lib.uc')();
const process=loadfile('/usr/libexec/cm2012-process-lib.uc')();
const locks=state.create({read:readfile,mkdir:function(p){return mkdir(p,0700);},list:lsdir,unlink,rmdir,
 write:function(p,v){state.atomic_write({open,chmod,rename,unlink},p,v);}});
const action=ARGV[0], owner=ARGV[1] || '', token=ARGV[2] || '';
function identity(pid) {
 if (!match(pid || '',/^[1-9][0-9]{0,6}$/)) return null;
 let role=process.role(readfile('/proc/'+pid+'/cmdline'));
 let record=process.parse(readfile('/proc/'+pid+'/stat'));
 return role && record && record.state!='Z' ? role+':'+record.start : null;
}
if (action=='remote-drain') {
 mkdir('/tmp/cm2012-wifi',0700);
 let handle=open('/tmp/cm2012-wifi/remote.guard.lock','a',0600);
 if (!handle) exit(1);
 if (!handle.lock('xn')) {handle.close();exit(0);}
 let result=1;
 try {result=system('/usr/libexec/cm2012-remote drain-locked');}
 catch(error) {handle.lock('u');handle.close();die('Remote recovery failed');}
 handle.lock('u');handle.close();
 exit(result);
} else if (action=='lock-acquire') {
 let value=token || trim(readfile('/proc/sys/kernel/random/uuid') || '');
 if (!locks.acquire(owner,value)) exit(1);
 print(value+'\n');
} else if (action=='lock-release') {
 if (!locks.release({owner,token})) exit(1);
} else if (action=='lock-inherited') {
 if (!locks.inherited(owner)) exit(1);
} else if (action=='process-identity') {
 let value=identity(owner);if (!value) exit(1);print(value+'\n');
} else if (action=='process-list') {
 for (let pid in lsdir('/proc') || []) {let value=identity(pid);if(value)print(pid+':'+value+'\n');}
} else exit(2);
