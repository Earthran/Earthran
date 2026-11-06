'use strict';
const net=require('net'),dns=require('dns').promises;
const blocked=new net.BlockList();
for(const [ip,prefix]of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.168.0.0',16],['192.88.99.0',24],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]])blocked.addSubnet(ip,prefix,'ipv4');
for(const [ip,prefix]of [['::',128],['::1',128],['fc00::',7],['fe80::',10],['ff00::',8],['2001:db8::',32],['2001::',23],['3fff::',20],['2002::',16],['64:ff9b::',96]])blocked.addSubnet(ip,prefix,'ipv6');
function isPublic(address){const family=net.isIP(address);if(!family)return false;if(family===6&&!/^[23][0-9a-f]{3}:/i.test(address))return false;return !blocked.check(address,family===4?'ipv4':'ipv6');}
async function publicHost(host){if(typeof host!=='string'||!host.trim()||host.length>253)throw Error('请填写服务器地址');const rows=net.isIP(host)?[{address:host}]:await dns.lookup(host,{all:true});if(!rows.length||rows.some(r=>!isPublic(r.address)))throw Error('禁止连接内网、回环、保留地址；请使用公网 VPS 地址');return rows[0].address;}
module.exports={isPublic,publicHost};
