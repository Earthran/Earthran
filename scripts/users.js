// Password is read from stdin; it never appears in process arguments.
const fs=require('fs');
const path=require('path');
const crypto=require('crypto');
const file=process.env.USERS_FILE||path.join(__dirname,'..','data','users.json');
const [action,username]=process.argv.slice(2);
if(!['add','delete','list'].includes(action)) throw Error('Usage: node scripts/users.js add|delete|list [username]');
let users=fs.existsSync(file)?JSON.parse(fs.readFileSync(file,'utf8')):[];
if(action==='list'){console.log(users.map(u=>u.username).join('\n'));process.exit(0);}
if(!/^[a-zA-Z0-9_.-]{3,64}$/.test(username||'')) throw Error('Username: 3-64 letters, numbers, _, . or -');
if(action==='delete'){users=users.filter(u=>u.username!==username);save();}else{
 let input='';process.stdin.setEncoding('utf8');process.stdin.on('data',s=>input+=s);process.stdin.on('end',()=>{
 const password=input.replace(/\r?\n$/,'');
 if(password.length<12||password.length>256) throw Error('Password must be 12-256 characters');
 const salt=crypto.randomBytes(16).toString('hex');
 const hash=crypto.scryptSync(password,salt,64).toString('hex');
 users=users.filter(u=>u.username!==username);users.push({username,salt,hash});save();
 });
}
function save(){fs.mkdirSync(path.dirname(file),{recursive:true,mode:0o700});fs.writeFileSync(file+'.tmp',JSON.stringify(users,null,2),{mode:0o600});fs.renameSync(file+'.tmp',file);console.log('Account updated. Existing sessions are revoked.');}
