'use strict';
const protocols = Object.freeze({
 'vless-tcp-tls':{name:'VLESS + TCP + TLS',protocol:'vless',tls:true},
 'vmess-tcp':{name:'VMess + TCP',protocol:'vmess',tls:false},
 'shadowsocks':{name:'Shadowsocks',protocol:'shadowsocks',tls:false},
 'vless-xhttp-reality':{name:'VLESS + XHTTP + Reality',protocol:'vless',tls:false},
 'socks5':{name:'SOCKS5（SK5）',protocol:'socks',tls:false},
 'vless-reality':{name:'VLESS + TCP + Reality',protocol:'vless',tls:false},
 'vmess-ws-tls':{name:'VMess + WS + TLS',protocol:'vmess',tls:true},
 'vless-ws-tls':{name:'VLESS + WS + TLS',protocol:'vless',tls:true},
 'trojan-tls':{name:'Trojan + TLS',protocol:'trojan',tls:true},
 'vless-grpc-tls':{name:'VLESS + gRPC + TLS',protocol:'vless',tls:true}
});
function buildTlsInbound(protocol,{certF,keyF,wsPath='/vmess',grpcService='earthran'}){
 const spec=protocols[protocol];
 if(!spec?.tls)throw Error('Unsupported TLS protocol');
 if(!certF||!keyF)throw Error('TLS certificate and key required');
 const settings=spec.protocol==='vless'?{clients:[],decryption:'none',encryption:'none',fallbacks:[]}:spec.protocol==='trojan'?{clients:[],fallbacks:[]}:{clients:[],disableInsecureEncryption:false};
 const network=protocol.includes('-ws-')?'ws':protocol.includes('-grpc-')?'grpc':'tcp';
 const stream={network,security:'tls',tlsSettings:{serverName:'',minVersion:'1.2',certificates:[{certificateFile:certF,keyFile:keyF}]}};
 if(network==='ws'){if(!wsPath.startsWith('/')||wsPath.length>200)throw Error('WS path must start with / and be at most 200 characters');stream.wsSettings={path:wsPath,headers:{}};}
 if(network==='grpc'){if(!/^[a-zA-Z0-9_.-]{1,80}$/.test(grpcService))throw Error('gRPC service name must contain 1-80 letters, numbers, _, . or -');stream.grpcSettings={serviceName:grpcService,multiMode:false};stream.tlsSettings.alpn=['h2'];}
 if(network==='tcp')stream.tcpSettings={};
 return {settings,stream};
}
function buildOtherInbound(protocol,options={}) {
 if(protocol==='vmess-tcp')return {settings:{clients:[],disableInsecureEncryption:false},stream:{network:'tcp',security:'none',tcpSettings:{}}};
 if(protocol==='shadowsocks')return {settings:{method:'aes-128-gcm',password:options.password||'',network:'tcp',clients:[]},stream:{network:'tcp',security:'none',tcpSettings:{}}};
 if(protocol==='socks5') {
  const {socksUser,socksPass}=options;
  if(typeof socksUser!=='string'||!socksUser.trim()||Buffer.byteLength(socksUser)>255||typeof socksPass!=='string'||socksPass.length<6||Buffer.byteLength(socksPass)>255)throw Error('SOCKS5 用户名不能为空，密码至少6位，账号和密码均不超过255字节');
  return {settings:{auth:'password',accounts:[{user:socksUser,pass:socksPass}],udp:false},stream:{network:'tcp',security:'none',tcpSettings:{}}};
 }
 if(!['vless-reality','vless-xhttp-reality'].includes(protocol))throw Error('Unsupported protocol');
 const xhttp=protocol==='vless-xhttp-reality';
 const path=options.xhttpPath||'/earthran';
 if(xhttp&&(!path.startsWith('/')||path.length>200||/[\r\n]/.test(path)))throw Error('XHTTP 路径需以 / 开头，长度不超过200');
 const stream={network:xhttp?'xhttp':'tcp',security:'reality',externalProxy:[],realitySettings:{show:false,xver:0,target:options.dest,serverNames:options.sniList,privateKey:options.priv,shortIds:[options.shortId||''],settings:{publicKey:options.pub,fingerprint:'chrome',serverName:options.sni,spiderX:'/'}}};
 if(xhttp)stream.xhttpSettings={path,mode:'auto'};else stream.tcpSettings={};
 return {settings:{clients:[],decryption:'none',encryption:'none',fallbacks:[]},stream};
}
module.exports={protocols,buildTlsInbound,buildOtherInbound};
