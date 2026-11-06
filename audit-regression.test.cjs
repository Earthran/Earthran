const fs=require('fs'),assert=require('node:assert/strict');
const source=fs.readFileSync('server.js','utf8');const start=source.indexOf("  socket.on('install:start', (cfg) => {")+"  socket.on('install:start', (cfg) => {".length;const end=source.indexOf('    const emit =',start);const preflight=new Function('cfg','socket',source.slice(start,end));
for(const panelPort of ['',0,-1,65536,1.5,'bad']){const out=[];preflight({panelPort,panelPass:'valid-password'},{emit:(event,data)=>out.push({event,data})});assert.equal(out[0]?.event,'install:failed');}
for(const panelPort of [1,443,65535]){const out=[];preflight({panelPort,panelPass:'valid-password'},{emit:(event,data)=>out.push({event,data})});assert.equal(out.length,0);}
const out=[];preflight({panelPort:443,panelPass:'short'},{emit:(event,data)=>out.push({event,data})});assert.equal(out[0]?.event,'install:failed');
console.log('PASS: installation preflight rejects missing/out-of-range/non-integer ports and short passwords before SSH');

{const results=[];preflight({panelPort:2096,panelPass:'valid-password'},{emit:(event,data)=>results.push({event,data})});assert.equal(results[0]?.event,'install:failed');}
const vm=require('node:vm');const helpers={normalizeBasePath:p=>p?'/'+p.replace(/^\/+|\/+$/g,'')+'/':'',fixBasePath:p=>'/'+p.replace(/^\/+|\/+$/g,'')+'/',genRandomBasePath:()=>'/random/',shSingle:s=>"'"+s+"'"};
const build=vm.runInNewContext(source.slice(source.indexOf('function buildInstallCommand('),source.indexOf('function buildPostInstallCommand('))+';buildInstallCommand',helpers);
const cmd=build({panelUser:'test',panelPass:'test-password',panelPort:2053,basePath:'testpath'});
assert(cmd.includes('PANEL_SUB_PORT_CONFLICT'));assert(cmd.indexOf('SUB_PORT=')<cmd.indexOf('/usr/local/x-ui/x-ui setting -username'));assert(cmd.includes('for p in "/testpath/" "/testpath/login"'));assert(cmd.includes('XUI_STABLE=$STABLE'));assert(cmd.includes('--max-time 10'));assert(source.includes('const urlScheme = usableProbe.proto;'));
console.log('PASS: reserved subscription port rejected; generated preflight, absolute probe paths, bounded requests, stable-service gate and measured URL scheme');
