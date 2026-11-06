'use strict';
const workspaceNames={servers:'我的服务器',overview:'工作台概览',install:'一键安装',node:'节点管理',domain:'域名与证书',rescue:'修复工具',cmd:'命令工具'};
function setWorkspaceNav(key){
 document.querySelectorAll('[data-nav]').forEach(button=>{
 const active=button.dataset.nav===key;
 button.classList.toggle('selected',active);
 if(active)button.setAttribute('aria-current','page');else button.removeAttribute('aria-current');
 });
 document.getElementById('workspaceTitle').textContent=workspaceNames[key]||'工作台';
}
async function logoutWorkspace(){
 try{const response=await fetch('/auth/logout',{method:'POST'});if(!response.ok)throw Error('退出失败，请重试');location.href='/login';}catch(error){alert(error.message);}
}
document.addEventListener('DOMContentLoaded',async()=>{
 setWorkspaceNav('overview');
 try{
 const response=await fetch('/api/me');
 if(response.status===401){location.href='/login';return;}
 if(!response.ok)throw Error('账号读取失败');
 const account=await response.json();
 document.getElementById('currentAccount').textContent=account.username;
 }catch{document.getElementById('currentAccount').textContent='暂时无法读取';}
});
