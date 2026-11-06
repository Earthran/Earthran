'use strict';
let realityAutoSource='';
function syncRealityTargetMode(){
 const automatic=document.getElementById('ndAutoTarget').checked;
 document.getElementById('ndTargetMode').value=automatic?'auto':'manual';
 for(const id of ['ndDest','ndSni'])document.getElementById(id).disabled=automatic;
 document.getElementById('ndAutoScanBtn').textContent=automatic?'立即优选':'扫描候选供我选择';
}
function setRealityTargetMode(automatic){
 document.getElementById('ndAutoTarget').checked=automatic;
 syncRealityTargetMode();
 document.getElementById('ndAutoTargetStatus').textContent=automatic?'自动模式：下方为只读结果；创建前扫描40个候选并更新 dest、SNI。':'手动模式：创建时使用下方 dest、SNI，不会自动覆盖。可扫描候选，再点击“使用此目标”。';
}
function applyBestRealityTarget(best){
 document.getElementById('ndDest').value=best.target+':443';
 document.getElementById('ndSni').value=best.target;
 document.getElementById('ndAutoTargetStatus').textContent='已从目标 VPS 优选 '+best.target+' · TLS 1.3 / h2 · 2次验证通过 · TCP + TLS 中位耗时 '+best.latency+' ms。DNS 不计入；自动模式下创建前重新优选。';
}
function scanBestRealityTarget(){
 const server=collectNdServer();if(!server)return;
 syncRealityTargetMode();
 realityAutoSource=server.host+':'+server.sshPort;
 document.getElementById('ndAutoScanBtn').disabled=true;
 document.getElementById('ndAutoTargetStatus').textContent='正在从目标 VPS 扫描40个全球与欧洲候选，每个进行2次验证，最多120秒；按TCP + TLS耗时排序…';
 document.getElementById('ndAutoTargetResults').replaceChildren();
 socket.emit('reality:auto',{server});
}
function setupRealityAuto(){
 socket.on('reality:auto:applied',data=>applyBestRealityTarget(data.best));
 socket.on('reality:auto:result',data=>{
  document.getElementById('ndAutoScanBtn').disabled=false;
  const current=document.getElementById('ndHost').value.trim()+':'+Number(document.getElementById('ndPort').value||22);
  if(realityAutoSource!==current){document.getElementById('ndAutoTargetStatus').textContent='服务器信息已改变，请重新扫描当前 VPS。';return;}
  if(!data.ok){document.getElementById('ndAutoTargetStatus').textContent=data.output||'没有可用候选，可取消自动优选并手动配置';return;}
  if(document.getElementById('ndAutoTarget').checked)applyBestRealityTarget(data.best);
  else document.getElementById('ndAutoTargetStatus').textContent='扫描完成：手动模式未覆盖当前配置，请点击“使用此目标”来应用。';
  const wrapper=document.createElement('div');wrapper.className='reality-auto-table';const table=document.createElement('table');
  const head=document.createElement('thead');const header=document.createElement('tr');for(const label of ['目标 / 解析 IP','验证结果','TCP','TLS','总耗时','操作']){const th=document.createElement('th');th.textContent=label;header.append(th);}head.append(header);table.append(head);const body=document.createElement('tbody');
  for(const row of data.rows||[]){const tr=document.createElement('tr');for(const text of [row.target+(row.ip?' / '+row.ip:''),row.ok?'TLS1.3 / h2 · 2次通过':'未通过',row.ok?row.tcpMs+' ms':'—',row.ok?row.tlsMs+' ms':'—',row.ok?row.latency+' ms':'—']){const td=document.createElement('td');td.textContent=text;tr.append(td);}const action=document.createElement('td');if(row.ok){const use=document.createElement('button');use.type='button';use.className='node-scan-button';use.textContent=row.target===data.best.target?'推荐 · 使用此目标':'使用此目标';use.onclick=()=>{const current=document.getElementById('ndHost').value.trim()+':'+Number(document.getElementById('ndPort').value||22);if(realityAutoSource!==current){document.getElementById('ndAutoTargetStatus').textContent='此结果属于其他服务器，请重新扫描当前 VPS。';return;}setRealityTargetMode(false);applyBestRealityTarget(row);document.getElementById('ndAutoTargetStatus').textContent='手动模式已选 '+row.target+'；创建时保留此目标，不再自动覆盖。';};action.append(use);}tr.append(action);body.append(tr);}table.append(body);wrapper.append(table);document.getElementById('ndAutoTargetResults').replaceChildren(wrapper);
 });
}
