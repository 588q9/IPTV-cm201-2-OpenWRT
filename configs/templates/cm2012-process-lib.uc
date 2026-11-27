'use strict';
// /proc comm may contain spaces and parentheses. The final ')' ends field 2.
function parse(record) {
 let row=match(trim(record || ''),/^([1-9][0-9]*) \((.*)\) (.*)$/);
 if (!row) return null;
 let fields=split(trim(row[3]),' ');
 if (length(fields)<20 || !match(fields[2],/^[0-9]+$/) ||
     !match(fields[3],/^[0-9]+$/) || !match(fields[19],/^[0-9]+$/)) return null;
 return {pid:row[1],state:fields[0],group:fields[2],session:fields[3],start:fields[19]};
}
function same(a,b) {return !!a && !!b && a.pid==b.pid && a.start==b.start;}
function role(command) {
 if (command=='/bin/sh\x00/usr/libexec/cm2012-wifi\x00run\x00' ||
     command=='/usr/libexec/cm2012-wifi\x00run\x00') return 'worker';
 if (command=='/usr/sbin/hostapd\x00/tmp/cm2012-wifi/hostapd.conf\x00') return 'host';
 if (command=='/usr/sbin/wpa_supplicant\x00-Dnl80211\x00-iwlan0\x00-c/tmp/cm2012-wifi/supplicant.conf\x00') return 'sta';
 return null;
}
return {parse,same,role};
