'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);
const file = process.env.USERS_FILE || path.join(__dirname, 'data', 'users.json');
module.exports = (app, io) => {
  const origin = process.env.PUBLIC_ORIGIN || 'http://127.0.0.1:3930';
  const secure = origin.startsWith('https://');
  if (process.env.NODE_ENV === 'production' && !secure) throw new Error('PUBLIC_ORIGIN must use HTTPS in production');
  const vault=require('./server-vault')();
  const sessions = new Map();
  const attempts = new Map();
  const cookieName = secure ? '__Host-earthran' : 'earthran';
  const users = () => { try { return JSON.parse(fs.readFileSync(file,'utf8')); } catch { return []; } };
  const session = (req) => {
    const token = (req.headers.cookie || '').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookieName+'='))?.slice(cookieName.length+1);
    const value = sessions.get(token);
    if (!value || value.expires < Date.now() || !users().some(u=>u.username===value.username && u.hash===value.hash)) { sessions.delete(token); return null; }
    return { ...value, token };
  };
  const sameOrigin = req => req.headers.origin === origin;
  setInterval(() => {
    for (const [key,value] of sessions) if(value.expires<Date.now()) sessions.delete(key);
    for (const [key,value] of attempts) if(value.until<Date.now()) attempts.delete(key);
  },60000).unref();
  app.disable('x-powered-by');
  app.use((req,res,next)=> { res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'}); next(); });
  app.get('/login', (_req,res)=>res.sendFile(path.join(__dirname,'login.html')));
  app.post('/auth/login', require('express').json({limit:'4kb'}), async (req,res,next)=> {
    try {
      if(!sameOrigin(req)) return res.sendStatus(403);
      const key = req.socket.remoteAddress;
      let rate = attempts.get(key);
      if(!rate || rate.until<Date.now()) { rate={count:0,until:Date.now()+900000}; attempts.set(key,rate); }
      if(++rate.count>20) return res.status(429).json({error:'登录尝试过多，请 15 分钟后重试'});
      const {username,password}=req.body || {};
      if(typeof username!=='string'||typeof password!=='string'||password.length>256) return res.sendStatus(400);
      const user=users().find(u=>u.username===username);
      const hash=await scrypt(password,user?.salt || 'earthran-invalid-user',64);
      if(!user || !crypto.timingSafeEqual(hash,Buffer.from(user.hash,'hex'))) return res.status(401).json({error:'账号或密码错误'});
      if(sessions.size>=10000) return res.status(503).json({error:'会话已满，请稍后重试'});
      const old=session(req); if(old) sessions.delete(old.token);
      const token=crypto.randomBytes(32).toString('hex');
      sessions.set(token,{username:user.username,hash:user.hash,expires:Date.now()+8*3600000});
      res.setHeader('Set-Cookie',`${cookieName}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800${secure?'; Secure':''}`);
      res.json({ok:true});
    } catch(e) { next(e); }
  });
  app.post('/auth/logout',(req,res)=> {
    if(!sameOrigin(req)) return res.sendStatus(403);
    const current=session(req);
    if(current) { sessions.delete(current.token); for(const socket of io.sockets.sockets.values()) if(socket.data.sessionToken===current.token) socket.disconnect(true); }
    res.setHeader('Set-Cookie',`${cookieName}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure?'; Secure':''}`);
    res.json({ok:true});
  });
  app.get('/assets/earthran-logo.png', (_req,res)=>res.sendFile(path.join(__dirname,'public','assets','earthran-logo.png')));
  app.get('/api/me', (req,res)=>{ const current=session(req); if(!current) return res.sendStatus(401); res.json({username:current.username}); });
  app.get('/api/health',(_req,res)=>res.json({ok:true}));
  app.use((req,res,next)=> { if(session(req)) return next(); if(req.path.startsWith('/api/')) return res.sendStatus(401); res.redirect('/login'); });
  app.get('/api/servers',(req,res)=>res.json(vault.list(session(req).username)));
  app.post('/api/servers',require('express').json({limit:'16kb'}),(req,res)=>{
    if(!sameOrigin(req))return res.sendStatus(403);
    try{res.json(vault.save(session(req).username,req.body));}catch(error){res.status(400).json({error:error.message});}
  });
  app.delete('/api/servers/:id',(req,res)=>{
    if(!sameOrigin(req))return res.sendStatus(403);
    try{vault.remove(session(req).username,req.params.id);res.json({ok:true});}catch(error){res.status(404).json({error:error.message});}
  });
  // Engine.IO requests bypass Express, so authenticate both handshake and polling/upgrade requests.
  io.engine.use((req,res,next)=> { if(req.headers.origin && !sameOrigin(req)) { res.writeHead(403); return res.end(); } if(!session(req)) { res.writeHead(401); return res.end(); } next(); });
  io.use((socket,next)=> {
    const current=session(socket.request);
    if(!current) return next(new Error('UNAUTHORIZED'));
    socket.data.sessionToken=current.token;
    socket.data.username=current.username;
    const timer=setTimeout(()=>socket.disconnect(true),Math.max(1,current.expires-Date.now()));
    socket.on('disconnect',()=>clearTimeout(timer));
    socket.use((_packet,done)=> { if(!session(socket.request)) { socket.disconnect(true); return done(new Error('UNAUTHORIZED')); } done(); });
    socket.use((packet,done)=>{
      const payload=packet[1];
      const cfg=payload?.server||payload;
      if(cfg&&typeof cfg==='object'&&cfg.serverId){
        try{const saved=vault.resolve(current.username,cfg.serverId);Object.assign(cfg,saved);delete cfg.privateKey;cfg.authType='password';}
        catch(error){const ack=packet[packet.length-1];if(typeof ack==='function')ack({ok:false,output:error.message,msg:error.message});socket.emit('vault:error',{message:error.message});return done(new Error('SERVER_ACCESS_DENIED'));}
      }
      done();
    });
    next();
  });
};
