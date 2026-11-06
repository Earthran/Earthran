'use strict';
const assert=require('node:assert/strict'),crypto=require('crypto'),{DatabaseSync}=require('node:sqlite'),qr=require('qrcode');
const {createIdentity,generateLink,clientSql}=require('./node-sharing');const {protocols}=require('./node-protocols');const {nodeInsert}=require('./panel-safety');
(async()=>{
const {privateKey,publicKey}=crypto.generateKeyPairSync('x25519');const priv=privateKey.export({type:'pkcs8',format:'der'}).subarray(-32).toString('base64url');const pub=publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64url');assert.equal(Buffer.from(priv,'base64url').length,32);assert.equal(crypto.createPublicKey(privateKey).export({type:'spki',format:'der'}).subarray(-32).toString('base64url'),pub);
for(const protocol of Object.keys(protocols)){
 const identity=createIdentity(protocol);const link=generateLink({protocol,host:'2001:4860:4860::8888',port:34567,remark:'Earthran 节点',identity,publicKey:pub,shortId:'0123456789abcdef',sni:'example.com',wsPath:'/proxy?x=1',grpcService:'earthran',xhttpPath:'/earthran',node:{socksUser:'alice',socksPass:'long-password-123'}});
 assert(!link.includes(priv));
 if(protocol.startsWith('vmess')){const parsed=JSON.parse(Buffer.from(link.slice(8),'base64').toString());assert.equal(parsed.id,identity.id);assert.equal(parsed.net,protocol==='vmess-tcp'?'tcp':'ws');assert.equal(parsed.tls,protocol==='vmess-tcp'?'':'tls');assert.equal(parsed.path,protocol==='vmess-tcp'?'':'/proxy?x=1');}
 else {const parsed=new URL(link);assert.equal(parsed.port,'34567');if(protocol.endsWith('reality')){assert.equal(parsed.searchParams.get('pbk'),pub);assert.equal(parsed.searchParams.get('sid'),'0123456789abcdef');}if(protocol==='vless-xhttp-reality'){assert.equal(parsed.searchParams.get('type'),'xhttp');assert(!parsed.searchParams.has('flow'));}if(protocol==='vless-reality')assert.equal(parsed.searchParams.get('flow'),'xtls-rprx-vision');}
 assert((await qr.toDataURL(link)).startsWith('data:image/png;base64,'));
}
for(const protocol of ['vless-reality','vless-xhttp-reality']){
 const identity=createIdentity(protocol);
 const options={protocol,host:'94.194.47.98',port:23456,remark:'Domain test',identity,publicKey:pub,shortId:'0123456789abcdef',sni:'www.cloudflare.com',xhttpPath:'/earthran'};
 const withDomain=new URL(generateLink({...options,node:{nodeDomain:' Node.Example.com '}}));
 assert.equal(withDomain.hostname,'node.example.com');assert.equal(withDomain.searchParams.get('sni'),'www.cloudflare.com');assert.equal(withDomain.port,'23456');
 assert.equal(new URL(generateLink({...options,node:{nodeDomain:''}})).hostname,'94.194.47.98');
 for(const invalid of ['https://example.com','example.com:443','example.com/path','alice@example.com','127.0.0.1','bad_domain.example.com'])assert.throws(()=>generateLink({...options,node:{nodeDomain:invalid}}));
}
const identity=createIdentity('vless-reality');const db=new DatabaseSync(':memory:');db.exec(`CREATE TABLE inbounds(id INTEGER PRIMARY KEY,port INTEGER,settings TEXT);CREATE TABLE clients(id INTEGER PRIMARY KEY,email TEXT NOT NULL UNIQUE,uuid TEXT,enable INTEGER,flow TEXT,sub_id TEXT);CREATE TABLE client_inbounds(client_id INTEGER,inbound_id INTEGER,flow_override TEXT,created_at INTEGER,PRIMARY KEY(client_id,inbound_id));CREATE TABLE client_traffics(id INTEGER PRIMARY KEY,email TEXT,inbound_id INTEGER,enable INTEGER);`);
const schemas={};for(const table of ['clients','client_inbounds','client_traffics'])schemas[table]=db.prepare('PRAGMA table_info('+table+')').all();const extra=clientSql(identity,schemas);db.exec(`BEGIN IMMEDIATE;INSERT INTO inbounds(port,settings) VALUES(34567,'{}');CREATE TEMP TABLE earthran_new_inbound(id INTEGER);INSERT INTO earthran_new_inbound VALUES(last_insert_rowid());`+extra+'COMMIT;');const record=db.prepare('SELECT * FROM clients').get();assert.equal(record.uuid,identity.id);assert.equal(record.enable,1);assert.equal(db.prepare('SELECT * FROM client_inbounds').get().client_id,record.id);assert.equal(db.prepare('SELECT * FROM client_inbounds').get().inbound_id,1);assert.equal(db.prepare('SELECT count(*) n FROM client_traffics').get().n,1);assert.equal(clientSql(identity,{clients:[],client_inbounds:[]}), '');assert.throws(()=>clientSql(identity,{clients:schemas.clients}));db.close();
const automatic=nodeInsert("INSERT INTO inbounds(port)VALUES(__EARTHRAN_PORT__);\nSELECT last_insert_rowid();",0);assert(automatic.includes('shuf -i 10000-60000'));assert(automatic.includes('NO_FREE_PORT'));assert(automatic.includes('NODE_NOT_LISTENING'));assert(automatic.indexOf('flock -n')<automatic.indexOf('shuf -i'));assert(!automatic.includes('DELETE FROM inbounds'));
console.log('PASS: all 10 share formats/QR generation, X25519 pairing, modern client+inbound+traffic relations, legacy fallback, locked auto-port selection');
})().catch(error=>{console.error(error);process.exitCode=1;});
