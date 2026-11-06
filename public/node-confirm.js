'use strict';
let nodeConfirmationPending=false;
function confirmNodeCreation(server,node){
 if(nodeConfirmationPending)return Promise.resolve(false);
 nodeConfirmationPending=true;
 const previous=document.activeElement;
 const dialog=document.createElement('dialog');dialog.className='earthran-confirm';dialog.setAttribute('aria-labelledby','nodeConfirmTitle');dialog.setAttribute('aria-describedby','nodeConfirmNotice');
 const header=document.createElement('div');header.className='confirm-heading';
 const eyebrow=document.createElement('p');eyebrow.className='confirm-eyebrow';eyebrow.textContent='EARTHRAN · 节点管理';
 const title=document.createElement('h2');title.id='nodeConfirmTitle';title.textContent='确认创建节点';
 const subtitle=document.createElement('p');subtitle.textContent='请核对目标服务器与节点配置';header.append(eyebrow,title,subtitle);
 const details=document.createElement('dl');details.className='confirm-details';
 const name=document.querySelector('input[name="proto"]:checked')?.closest('label')?.querySelector('.proto-name')?.textContent||node.protocol;
 const rows=[['目标服务器',server.host+':'+server.sshPort],['SSH 用户',server.sshUser],['协议',name],['节点名称',node.remark||'my-node'],['节点端口',node.autoPort?'自动分配空闲端口（10000–60000）':String(node.port)]];
 const domain=node.protocol.endsWith('-tls')?node.tlsHost:node.protocol.endsWith('reality')?node.nodeDomain:'';
 if(domain)rows.push(['节点域名',domain]);
 if(node.protocol.endsWith('reality'))rows.push(['伪装目标',node.autoTarget?'创建前从目标 VPS 自动优选':node.dest],...(!node.autoTarget?[['SNI',node.sni]]:[]));
 for(const [label,value]of rows){const dt=document.createElement('dt');dt.textContent=label;const dd=document.createElement('dd');dd.textContent=value;details.append(dt,dd);}
 const notice=document.createElement('div');notice.className='confirm-notice';notice.id='nodeConfirmNotice';notice.textContent='操作前自动备份面板数据库；发现端口冲突就停止，保留原节点和客户端。写入后会短暂重启面板，连接可能暂时中断。';
 const actions=document.createElement('div');actions.className='confirm-actions';const cancel=document.createElement('button');cancel.type='button';cancel.className='btn btn-secondary';cancel.textContent='返回修改';const submit=document.createElement('button');submit.type='button';submit.className='btn btn-primary';submit.textContent='确认创建';actions.append(cancel,submit);dialog.append(header,details,notice,actions);document.body.append(dialog);
 return new Promise(resolve=>{let settled=false;const finish=value=>{if(settled)return;settled=true;nodeConfirmationPending=false;dialog.close();dialog.remove();previous?.focus();resolve(value);};cancel.onclick=()=>finish(false);submit.onclick=()=>{submit.disabled=true;submit.textContent='正在提交…';finish(true);};dialog.addEventListener('cancel',event=>{event.preventDefault();finish(false);});dialog.showModal();cancel.focus();});
}
