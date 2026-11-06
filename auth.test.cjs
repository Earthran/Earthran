const {spawn}=require('child_process');
const fs=require('fs'),path=require('path'),crypto=require('crypto'),assert=require('assert/strict');
(async()=>{
const file=path.join(__dirname,'.test-users.json');
const salt=crypto.randomBytes(16).toString('hex');
fs.writeFileSync(file,JSON.stringify([{username:'alice',salt,hash:crypto.scryptSync('test-password-123',salt,64).toString('hex')}]));
const vaultDir=fs.mkdtempSync(path.join(require('os').tmpdir(),'earthran-api-test-'));
const origin='http://127.0.0.1:13930';
const child=spawn(process.execPath,['server.js'],{env:{...process.env,PORT:'13930',PUBLIC_ORIGIN:origin,USERS_FILE:file,DATA_DIR:vaultDir},stdio:'ignore'});
try{
let ready=false;for(let i=0;i<50;i++){try{await fetch(origin+'/api/health');ready=true;break;}catch{await new Promise(r=>setTimeout(r,100));}}assert(ready);
assert.equal((await fetch(origin,{redirect:'manual'})).status,302);
assert.equal((await fetch(origin+'/api/me')).status,401);
assert.equal((await fetch(origin+'/assets/earthran-logo.png')).status,200);
assert.equal((await fetch(origin+'/socket.io/?EIO=4&transport=polling')).status,401);
const login=async(originHeader,password)=>fetch(origin+'/auth/login',{method:'POST',headers:{'Content-Type':'application/json',Origin:originHeader},body:JSON.stringify({username:'alice',password})});
assert.equal((await login('https://evil.example','test-password-123')).status,403);
assert.equal((await login(origin,'wrong')).status,401);
const valid=await login(origin,'test-password-123');assert.equal(valid.status,200);
const cookie=valid.headers.get('set-cookie').split(';')[0];
assert.deepEqual(await (await fetch(origin+'/api/me',{headers:{Cookie:cookie}})).json(),{username:'alice'});
assert.equal((await fetch(origin,{headers:{Cookie:cookie}})).status,200);
assert.equal((await fetch(origin+'/api/servers')).status,401);
const apiHeaders={Cookie:cookie,Origin:origin,'Content-Type':'application/json'};
const payload={name:'API test',host:'192.0.2.1',sshPort:22,remember:true,password:'never-return-this-secret'};
assert.equal((await fetch(origin+'/api/servers',{method:'POST',headers:{...apiHeaders,Origin:'https://evil.example'},body:JSON.stringify(payload)})).status,403);
const savedResponse=await fetch(origin+'/api/servers',{method:'POST',headers:apiHeaders,body:JSON.stringify(payload)});assert.equal(savedResponse.status,200);const saved=await savedResponse.json();assert.equal(saved.hasCredential,true);assert(!JSON.stringify(saved).includes(payload.password));
const listed=await (await fetch(origin+'/api/servers',{headers:{Cookie:cookie}})).json();assert.equal(listed.length,1);assert(!JSON.stringify(listed).includes(payload.password));
assert.equal((await fetch(origin+'/api/servers/'+saved.id,{method:'DELETE',headers:apiHeaders})).status,200);
assert.equal((await (await fetch(origin+'/api/servers',{headers:{Cookie:cookie}})).json()).length,0);
assert.equal((await fetch(origin+'/socket.io/?EIO=4&transport=polling',{headers:{Cookie:cookie,Origin:origin}})).status,200);
assert.equal((await fetch(origin+'/socket.io/?EIO=4&transport=polling',{headers:{Cookie:cookie,Origin:'https://evil.example'}})).status,403);
assert.equal((await fetch(origin+'/auth/logout',{method:'POST',headers:{Cookie:cookie,Origin:origin}})).status,200);
assert.equal((await fetch(origin,{headers:{Cookie:cookie},redirect:'manual'})).status,302);
const second=await login(origin,'test-password-123');const cookie2=second.headers.get('set-cookie').split(';')[0];fs.writeFileSync(file,'[]');
assert.equal((await fetch(origin,{headers:{Cookie:cookie2},redirect:'manual'})).status,302);
console.log('PASS: page gate, websocket/polling gate, origin checks, invalid/valid login, logout, deleted account revocation');
}finally{child.kill();fs.unlinkSync(file);fs.rmSync(vaultDir,{recursive:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
