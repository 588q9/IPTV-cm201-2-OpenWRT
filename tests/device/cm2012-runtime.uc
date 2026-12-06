'use strict';
// Native contracts operate only under a fresh, explicitly supplied RAM job.
import { readfile, writefile, open, mkdir, lsdir, unlink, rmdir, chmod, rename } from 'fs';
const root=ARGV[0];
if (!match(root || '',/^\/tmp\/cm2012-build-[a-z0-9]+$/)) die('Isolated job required');
const state=loadfile((ARGV[1] || '/usr/libexec')+'/cm2012-state-lib.uc')();
const process=loadfile((ARGV[1] || '/usr/libexec')+'/cm2012-process-lib.uc')();
function checked(path) {if(index(path,root+'/')!=0)die('Fixture path escaped job');return path;}
const io={read:function(p){return readfile(checked(p));},list:function(p){return lsdir(checked(p));},
 mkdir:function(p){return mkdir(checked(p),0700);},unlink:function(p){return unlink(checked(p));},
 rmdir:function(p){return rmdir(checked(p));},
 write:function(p,v){state.atomic_write({open,chmod,rename,unlink},checked(p),v);}};
const locks=state.create(io),token='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
let handle=locks.acquire('update',token);
if (!handle || !locks.inherited(token) || locks.inherited('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')) die('Lock inheritance failed');
if (locks.acquire('proxy',token) || locks.release({owner:'proxy',token})) die('Lock ownership failed');
if (!locks.release(handle) || locks.release(handle)) die('Lock release failed');
let stat=process.parse(readfile('/proc/self/stat'));
if (!stat || !stat.start || !stat.pid) die('Real proc identity failed');
let odd=process.parse('42 (a ) b (c)) S 1 42 42 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 123\n');
if (!odd || odd.start!='123') die('Proc comm parser failed');
let probe="import {open} from 'fs'; let f=open(ARGV[0],'a',0600); if(!f)exit(2); let locked=!!f.lock('xn'); f.close(); exit(locked==(ARGV[1]=='free')?0:1);\n";
if (!writefile(root+'/lock-probe.uc',probe)) die('Lock probe write failed');
let first=open(root+'/kernel.lock','a',0600);
if (!first || !first.lock('xn') || system('ucode '+root+'/lock-probe.uc '+root+'/kernel.lock busy')!=0) die('Kernel serialization failed');
first.close();
if (system('ucode '+root+'/lock-probe.uc '+root+'/kernel.lock free')!=0) die('Kernel lock was not released on close');
print('NATIVE_RUNTIME_LOCK_AND_PROCESS_OK\n');
