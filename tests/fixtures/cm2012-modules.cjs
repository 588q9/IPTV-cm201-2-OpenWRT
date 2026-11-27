'use strict';
const assert = require('node:assert/strict');
const load = require('./ucode-loader.cjs').createLoader();
const ipv4 = load('/usr/libexec/cm2012-ipv4-lib.uc');
assert.equal(ipv4.ipv4('192.0.2.1'), 3221225985);
assert.equal(ipv4.ipv4('192.00.2.1'), null);
assert.deepEqual(ipv4.cidr('192.0.2.0/24'), {address:3221225984,prefix:24,block:256});
assert.equal(ipv4.cidr('192.0.2.1/24'), null);
assert.equal(ipv4.subnet('192.0.2.37/24'), '192.0.2.0/24');
const diff = load('/usr/libexec/cm2012-uci-diff.uc');
const before = {lan:{'.type':'interface',device:'ap0',dns:['192.0.2.1']}};
const applied = {lan:{'.type':'interface',device:'br-lan',dns:['192.0.2.1','192.0.2.2']}};
const current = {lan:{...applied.lan,dns:[...applied.lan.dns,'192.0.2.3'],metric:'20'}};
assert.deepEqual(diff.restore_diff(before,applied,current), [
 {section:'lan',option:'device',value:'ap0'}, {section:'lan',option:'dns',value:['192.0.2.1','192.0.2.3']}]);
const anonymous={'.anonymous':true,'.type':'rule',target:'ACCEPT'};
assert.throws(()=>diff.restore_diff({a:anonymous,b:anonymous},{c:anonymous,d:anonymous},{}), /Ambiguous anonymous/);
const facade=load('/usr/libexec/cm2012-network-lib.uc');
assert.equal(facade.subnet, ipv4.subnet);
assert.equal(facade.restore_diff, diff.restore_diff);
for (const name of ['transaction','subscription','guard'])
 assert.equal(typeof load('/usr/libexec/cm2012-proxy-'+name+'.uc').create, 'function');
assert.equal(typeof load('/usr/libexec/cm2012-provider-cache.uc').create, 'function');
const {os,lib,factory}=require('./cm2012-proxy-harness.cjs');
const firstIO=os(),secondIO=os(),first=factory.create(firstIO,lib),second=factory.create(secondIO,lib);
const a=first.apply({enabled:'1',expected_revision:'0'}),b=second.apply({enabled:'0',expected_revision:'0'});
assert.ok(a.token);assert.ok(b.token);
assert.equal(first.transaction(a.token).error,undefined);
assert.equal(first.confirm({token:a.token}).confirmed,true);
assert.equal(second.status().pending,true,'separate service contexts keep separate journals');
assert.equal(second.status().enabled,false);
assert.equal(second.transaction(b.token).error,undefined);
assert.equal(second.rollback({token:b.token}).rollback,true);
const lockedIO=os(),locked=factory.create(lockedIO,lib),handle=lockedIO.writer_acquire(null);
assert.ok(locked.apply({enabled:'1',expected_revision:'0'}).error);
assert.deepEqual(JSON.parse(lockedIO.read('/tmp/cm2012-wifi/apply.lock/owner')),handle);
assert.equal(lockedIO.writer_release(handle),true,'a rejected service write preserves another lock handle');
for(const point of ['config','uuid']) {
 const io=os(),svc=factory.create(io,lib);
 // Fail after lock acquisition, rather than inside the lock implementation.
 const acquire=io.writer_acquire;
 io.writer_acquire=token=>{const h=acquire(token);io[point]=()=>{throw Error('synthetic failure')};return h};
 assert.ok(svc.update_subscription({expected_revision:'0'}).error);
 assert.equal(io.exists('/tmp/cm2012-wifi/apply.lock'),false,point+' error must release its lock');
}
{
 const io=os(),svc=factory.create(io,lib),release=io.writer_release;
 io.writer_release=()=>false;
 const result=svc.save_subscription({subscription_url:'https://example.test/new',expected_revision:'0'});
 assert.ok(result.error,'lock release failure cannot report a successful save');
 assert.ok(io.exists('/tmp/cm2012-wifi/apply.lock'));
 io.writer_release=release;
 const retried=svc.save_subscription({subscription_url:'https://example.test/new',expected_revision:'1'});
 assert.equal(retried.error,undefined,'the retained handle can be released before retry');
 assert.equal(io.exists('/tmp/cm2012-wifi/apply.lock'),false);
}
console.log('PRODUCTION_MODULE_BOUNDARIES_OK');
