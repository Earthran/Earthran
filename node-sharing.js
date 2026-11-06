'use strict';
const crypto=require('crypto');
function resolveShareHost(protocol,serverHost,nodeDomain){
 if(!protocol.endsWith('reality')||!String(nodeDomain||'').trim())return serverHost;
 const raw=String(nodeDomain).trim();
 if(/[\s:/\\@?#]/.test(raw))throw Error('节点域名只能填写域名，不含协议、端口或路径');
 const domain=require('url').domainToASCII(raw.replace(/\.$/,''));
 if(require('net').isIP(domain)||! /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(domain))throw Error('节点域名格式无效，请只填写域名，不含协议、端口或路径');
 return domain.toLowerCase();
}
function createIdentity(protocol,node={}){
 return {method:protocol==='shadowsocks'?'aes-128-gcm':'',id:crypto.randomUUID(),email:'earthran-'+crypto.randomBytes(8).toString('hex'),password:crypto.randomBytes(24).toString('base64url'),enable:true,flow:protocol==='vless-reality'?'xtls-rprx-vision':'',security:protocol==='shadowsocks'?'aes-128-gcm':'auto',subId:crypto.randomBytes(12).toString('hex'),limitIp:0,totalGB:0,expiryTime:0,tgId:0,reset:0,comment:'Earthran',created_at:Date.now(),updated_at:Date.now()};
}
function generateLink({protocol,host,port,remark,identity,publicKey,shortId,sni,wsPath,grpcService,xhttpPath,node={}}){
 host=resolveShareHost(protocol,host,node.nodeDomain);
 const address=host.includes(':')?'['+host.replace(/^\[|\]$/g,'')+']':host;
 const tag=encodeURIComponent(remark);
 if(protocol==='shadowsocks')return 'ss://'+Buffer.from('aes-128-gcm:'+identity.password).toString('base64url')+'@'+address+':'+port+'#'+tag;
 if(protocol==='vmess-tcp')return 'vmess://'+Buffer.from(JSON.stringify({v:'2',ps:remark,add:host,port:String(port),id:identity.id,aid:'0',scy:'auto',net:'tcp',type:'none',host:'',path:'',tls:''})).toString('base64');
 if(protocol==='vmess-ws-tls')return 'vmess://'+Buffer.from(JSON.stringify({v:'2',ps:remark,add:host,port:String(port),id:identity.id,aid:'0',scy:'auto',net:'ws',type:'none',host:sni,path:wsPath,tls:'tls',sni})).toString('base64');
 if(protocol==='socks5')return 'socks://'+Buffer.from(node.socksUser+':'+node.socksPass).toString('base64')+'@'+address+':'+port+'#'+tag;
 const query=new URLSearchParams();const reality=protocol.endsWith('reality');
 query.set('security',reality?'reality':'tls');query.set('sni',sni);
 const type=protocol.includes('-ws-')?'ws':protocol.includes('-grpc-')?'grpc':protocol.includes('-xhttp-')?'xhttp':'tcp';query.set('type',type);
 if(protocol.startsWith('vless'))query.set('encryption','none');
 if(reality){query.set('pbk',publicKey);query.set('sid',shortId);query.set('fp','chrome');if(protocol==='vless-reality')query.set('flow','xtls-rprx-vision');}
 if(type==='ws'){query.set('path',wsPath);query.set('host',sni);}
 if(type==='grpc'){query.set('serviceName',grpcService);query.set('mode','gun');query.set('alpn','h2');}
 if(type==='xhttp'){query.set('path',xhttpPath||'/earthran');query.set('mode','auto');}
 const scheme=protocol==='trojan-tls'?'trojan':'vless';
 return scheme+'://'+encodeURIComponent(scheme==='trojan'?identity.password:identity.id)+'@'+address+':'+port+'?'+query+'#'+tag;
}
const literal=value=>value===null?'NULL':typeof value==='number'?String(value):typeof value==='boolean'?(value?'1':'0'):"'"+String(value).replace(/'/g,"''")+"'";
function clientSql(identity,schemas){
 if(!schemas.clients?.length&&!schemas.client_inbounds?.length)return ''; // legacy uses settings.clients
 if(!schemas.clients?.length||!schemas.client_inbounds?.length)throw Error('面板客户端表结构不完整，停止创建');
 for(const name of ['id','email','uuid','enable'])if(!schemas.clients.some(c=>c.name===name))throw Error('不支持的客户端表结构');
 const now=Date.now();const values={method:identity.method,email:identity.email,uuid:identity.id,password:identity.password,flow:identity.flow,security:identity.security,enable:1,sub_id:identity.subId,created_at:now,updated_at:now,reverse:'',client_host_rule_ids:'[]',traffic_reset:'never',traffic_reset_day:1};
 function insert(table,cols,map,expressions={}){
  const keys=[],vals=[];
  for(const col of cols){if(col.name==='id'&&col.pk)continue;if(Object.hasOwn(expressions,col.name)){keys.push(col.name);vals.push(expressions[col.name]);}else if(Object.hasOwn(map,col.name)){keys.push(col.name);vals.push(literal(map[col.name]));}else if(col.notnull&&!col.dflt_value){if(/INT|REAL|NUM/i.test(col.type)){keys.push(col.name);vals.push('0');}else if(/TEXT|VARCHAR/i.test(col.type)){keys.push(col.name);vals.push("''");}else throw Error('未知必填列：'+table+'.'+col.name);}}
  if(keys.some(k=>!/^\w+$/.test(k)))throw Error('无效数据库列');
  return 'INSERT INTO '+table+' ('+keys.map(k=>'"'+k+'"').join(',')+') VALUES ('+vals.join(',')+');\n';
 }
 if(!schemas.client_inbounds.some(c=>c.name==='client_id')||!schemas.client_inbounds.some(c=>c.name==='inbound_id'))throw Error('不支持的客户端关联表');
 let sql=insert('clients',schemas.clients,values);
 sql+=insert('client_inbounds',schemas.client_inbounds,{flow_override:identity.flow,created_at:now},{client_id:'(SELECT id FROM clients WHERE email='+literal(identity.email)+')',inbound_id:'(SELECT id FROM earthran_new_inbound)'});
 if(schemas.client_traffics?.length)sql+=insert('client_traffics',schemas.client_traffics,{email:identity.email,enable:1,total:0,expiry_time:0,reset:0},{inbound_id:'(SELECT id FROM earthran_new_inbound)',client_id:'(SELECT id FROM clients WHERE email='+literal(identity.email)+')'});
 return sql;
}
module.exports={createIdentity,generateLink,clientSql,resolveShareHost};
