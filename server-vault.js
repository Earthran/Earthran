'use strict';
const fs=require('fs'),path=require('path'),crypto=require('crypto');
module.exports=function createVault(directory=process.env.DATA_DIR||path.join(__dirname,'data')){
 fs.mkdirSync(directory,{recursive:true,mode:0o700});
 const keyFile=path.join(directory,'vault.key');
 let key;
 if(process.env.VAULT_KEY){key=Buffer.from(process.env.VAULT_KEY,'hex');if(key.length!==32||!/^[a-f0-9]{64}$/i.test(process.env.VAULT_KEY))throw Error('VAULT_KEY must be 64 hex characters');}
 else {if(process.env.NODE_ENV==='production')throw Error('Set VAULT_KEY for encrypted server storage');if(!fs.existsSync(keyFile))fs.writeFileSync(keyFile,crypto.randomBytes(32),{mode:0o600,flag:'wx'});key=fs.readFileSync(keyFile);}
 const file=path.join(directory,'servers.json');
 const read=()=>fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):[];
 const write=rows=>{fs.writeFileSync(file+'.tmp',JSON.stringify(rows,null,2),{mode:0o600});fs.renameSync(file+'.tmp',file);};
 function encrypt(value){const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',key,iv);const ciphertext=Buffer.concat([cipher.update(value,'utf8'),cipher.final()]);return {iv:iv.toString('hex'),tag:cipher.getAuthTag().toString('hex'),value:ciphertext.toString('hex')};}
 function decrypt(secret){const cipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(secret.iv,'hex'));cipher.setAuthTag(Buffer.from(secret.tag,'hex'));return Buffer.concat([cipher.update(Buffer.from(secret.value,'hex')),cipher.final()]).toString('utf8');}
 const publicRow=({secret,owner,...row})=>({...row,hasCredential:!!secret});
 return {
 list(owner){return read().filter(r=>r.owner===owner).map(publicRow);},
 save(owner,input){const rows=read();const old=input.id?rows.find(r=>r.id===input.id&&r.owner===owner):null;if(input.id&&!old)throw Error('记录不存在');
 const clean=(v,max)=>String(v||'').trim().slice(0,max);
 const row={id:old?.id||crypto.randomUUID(),owner,name:clean(input.name,80),host:clean(input.host,253),sshPort:Number(input.sshPort??22),sshUser:clean(input.sshUser||'root',64),domain:clean(input.domain,253),panelUrl:clean(input.panelUrl,1000),updatedAt:new Date().toISOString()};
 if(!row.name||!row.host||/[\s/\\]/.test(row.host)||!Number.isInteger(row.sshPort)||row.sshPort<1||row.sshPort>65535)throw Error('请填写名称、有效主机地址和 SSH 端口');
 if(row.panelUrl&&!/^https?:\/\//i.test(row.panelUrl))throw Error('面板地址需以 http:// 或 https:// 开头');
 if(!old&&rows.filter(r=>r.owner===owner).length>=100)throw Error('每个账号最多保存100台服务器');
 if(input.remember){if(input.password){if(typeof input.password!=='string'||input.password.length>4096)throw Error('密码过长');row.secret=encrypt(input.password);}else if(old?.secret)row.secret=old.secret;else throw Error('请填写要保存的 SSH 密码');}
 write([...rows.filter(r=>r.id!==row.id),row]);return publicRow(row);},
 remove(owner,id){const rows=read();if(!rows.some(r=>r.owner===owner&&r.id===id))throw Error('记录不存在');write(rows.filter(r=>!(r.owner===owner&&r.id===id)));},
 resolve(owner,id){const row=read().find(r=>r.owner===owner&&r.id===id);if(!row)throw Error('记录不存在');if(!row.secret)throw Error('此服务器未保存 SSH 密码，请手动填写');return {host:row.host,sshPort:row.sshPort,sshUser:row.sshUser,password:decrypt(row.secret)};}
 };
};
