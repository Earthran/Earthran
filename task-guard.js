'use strict';
const fs=require('fs'),path=require('path');
const {publicHost}=require('./network-policy');
const eventResults={ 'reality:auto':['reality:auto:result'], 'ssh:test':[], 'rescue:run':[], 'domain:check':[], 'ssl:status':[], 'ssl:enable':['ssl:result'], 'reality:scan':['reality:scan:result'], 'node:create':['node:result'], 'install:start':['install:done','install:failed','install:aborted'], 'node:list':['node:list:result'],'node:fixver':['node:fixver:result'],'node:restart':['node:restart:result'],'node:accesslog':['node:accesslog:result'],'node:diag':['node:diag:result'],'cmd:run':[]};
module.exports=function taskGuard(io){
 const userLimit=Number(process.env.MAX_USER_TASKS||2),totalLimit=Number(process.env.MAX_TOTAL_TASKS||20);
 if(!Number.isInteger(userLimit)||!Number.isInteger(totalLimit)||userLimit<1||totalLimit<userLimit||totalLimit>100)throw Error('Invalid task concurrency limits');
 const active=new Map(),targets=new Set();let total=0;
 const dir=process.env.DATA_DIR||path.join(__dirname,'data');fs.mkdirSync(dir,{recursive:true});
 function audit(row){try{const file=path.join(dir,'audit.jsonl');if(fs.existsSync(file)&&fs.statSync(file).size>5*1024*1024)fs.renameSync(file,path.join(dir,'audit.previous.jsonl'));fs.appendFileSync(file,JSON.stringify({at:new Date().toISOString(),...row})+'\n',{mode:0o600});}catch{console.error('Audit write failed');}}
 io.use((socket,next)=>{
 const jobs=new Map(),user=socket.data.username;
 const emit=socket.emit.bind(socket);
 function finish(event,status){const job=jobs.get(event);if(!job)return;jobs.delete(event);if(job.target)targets.delete(job.target);clearTimeout(job.timer);total--;active.set(user,Math.max(0,(active.get(user)||1)-1));audit({user,event,status,durationMs:Date.now()-job.start});}
 socket.data.failTask=event=>finish(event,'failed');
 socket.emit=function(event,...args){for(const [name]of jobs)if(eventResults[name]?.includes(event))finish(name,args[0]?.ok===false||event==='install:failed'?'failed':'finished');return emit(event,...args);};
 socket.on('disconnect',()=>{for(const [event]of jobs)finish(event,'disconnected');});
 socket.use(async(packet,done)=>{
 const [event,data]=packet;
 if(event==='install:abort')return done();
 const fail=message=>{const ack=packet[packet.length-1];if(typeof ack==='function')ack({ok:false,msg:message,output:message});else{for(const result of eventResults[event]||[])emit(result,{ok:false,output:message,error:message});}emit('task:error',{message});audit({user,event:Object.hasOwn(eventResults,event)?event:'unsupported',status:'rejected'});};
 if(!Object.hasOwn(eventResults,event)){fail('不支持的操作');return;}
 if(jobs.has(event)||(active.get(user)||0)>=userLimit||total>=totalLimit){fail('任务繁忙：每个账号最多'+userLimit+'项任务，全站最多'+totalLimit+'项；同一操作请等待完成后再试');return;}
 const start=Date.now();
 const timer=setTimeout(()=>{finish(event,'timeout');emit('task:error',{message:'任务达到20分钟上限，已断开 SSH；请检查远端状态'});socket.disconnect(true);},20*60000);timer.unref();
 jobs.set(event,{start,timer});active.set(user,(active.get(user)||0)+1);total++;
 try{
  if(event!=='reality:scan'){
   const cfg=data?.server||data;if(!cfg||typeof cfg!=='object')throw Error('缺少服务器信息');
   const port=Number(cfg.sshPort||22);if(!Number.isInteger(port)||port<1||port>65535)throw Error('SSH 端口无效');
   // Resolve once and pin the public IP, preventing DNS rebinding at SSH connect time.
   cfg.host=await Promise.race([publicHost(cfg.host),new Promise((_,reject)=>{const timeout=setTimeout(()=>reject(Error('地址解析超时')),5000);timeout.unref();})]);
  }
  if(event!=='reality:scan'){
    const cfg=data?.server||data;const target=cfg.host+':'+Number(cfg.sshPort||22);
    if(['install:start','node:create','node:fixver','node:restart','rescue:run','ssl:enable','cmd:run'].includes(event)){
      if(targets.has(target))throw Error('该服务器正在执行其他任务，请稍后再试');
      targets.add(target);jobs.get(event).target=target;
    }
  }
  const ack=packet[packet.length-1];if(typeof ack==='function')packet[packet.length-1]=result=>{finish(event,result?.ok===false?'failed':'finished');ack(result);};
  audit({user,event,status:'started'});done();
 }catch(error){finish(event,'rejected');fail(error.message);}
 });
 next();
 });
};
