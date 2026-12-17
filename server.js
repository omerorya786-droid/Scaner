require('dotenv').config();
const express=require('express'),rl=require('express-rate-limit'),dns=require('dns').promises,net=require('net'),Database=require('better-sqlite3');
const app=express(),db=new Database(process.env.DB_PATH||'orya.db');
db.exec('CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY,url TEXT,t INTEGER,result TEXT)');
app.use(express.json({limit:'10kb'}));
app.use((q,s,n)=>{s.set('Access-Control-Allow-Origin',process.env.ALLOWED_ORIGIN||'*');s.set('Access-Control-Allow-Headers','Content-Type');s.set('Access-Control-Allow-Methods','GET,POST');if(q.method==='OPTIONS')return s.sendStatus(204);n()});
app.use('/api',rl({windowMs:60000,max:30,standardHeaders:true}));
// SSRF guard: block loopback, private, link-local (cloud metadata 169.254.x), CGNAT, multicast
const priv=ip=>{if(net.isIPv6(ip))return/^(::1?$|f[cd]|fe80)/i.test(ip)||(ip.toLowerCase().startsWith('::ffff:')&&priv(ip.slice(7)));const[a,b]=ip.split('.').map(Number);return a===0||a===10||a===127||a>=224||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===100&&b>=64&&b<=127)};
async function safeIps(h){h=h.replace(/^\[|\]$/g,'').toLowerCase();if(h==='localhost'||/\.(local|internal|localhost)$/.test(h))return null;const ips=net.isIP(h)?[h]:(await dns.lookup(h,{all:true})).map(x=>x.address);return ips.length&&!ips.some(priv)?ips:null}
const parse=s=>{try{const u=new URL(s);return/^https?:$/.test(u.protocol)&&s.length<=2048?u:null}catch{return null}};
const tmo=ms=>AbortSignal.timeout(ms);
async function redirects(start){const hops=[];let cur=start;for(let i=0;i<5;i++){const u=parse(cur);if(!u||!await safeIps(u.hostname).catch(()=>null)){hops.push({url:cur,blocked:true});break}
 const r=await fetch(u,{method:'HEAD',redirect:'manual',signal:tmo(5000)});hops.push({url:u.href,status:r.status});const l=r.headers.get('location');if(r.status>=300&&r.status<400&&l)cur=new URL(l,u).href;else break}return hops}
async function gsb(url){const k=process.env.GOOGLE_SAFE_BROWSING_KEY;if(!k)return{status:'not_configured'};
 const r=await fetch('https://safebrowsing.googleapis.com/v4/threatMatches:find?key='+k,{method:'POST',headers:{'Content-Type':'application/json'},signal:tmo(8000),body:JSON.stringify({client:{clientId:'orya-scanner-pro',clientVersion:'1.0.0'},threatInfo:{threatTypes:['MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE','POTENTIALLY_HARMFUL_APPLICATION'],platformTypes:['ANY_PLATFORM'],threatEntryTypes:['URL'],threatEntries:[{url}]}})});
 if(!r.ok)return{status:'error',http:r.status};const d=await r.json();return{status:'ok',matches:(d.matches||[]).map(m=>m.threatType)}}
async function vt(url){const k=process.env.VIRUSTOTAL_API_KEY;if(!k)return{status:'not_configured'};
 const id=Buffer.from(url).toString('base64url');const r=await fetch('https://www.virustotal.com/api/v3/urls/'+id,{headers:{'x-apikey':k},signal:tmo(8000)});
 if(r.status===404)return{status:'ok',known:false};if(!r.ok)return{status:'error',http:r.status};const s=(await r.json()).data.attributes.last_analysis_stats;return{status:'ok',known:true,malicious:s.malicious,suspicious:s.suspicious,harmless:s.harmless,undetected:s.undetected}}
app.get('/api/health',(q,s)=>s.json({ok:true,version:'1.0.0',providers:{gsb:!!process.env.GOOGLE_SAFE_BROWSING_KEY,vt:!!process.env.VIRUSTOTAL_API_KEY}}));
app.post('/api/scan',async(q,s)=>{const u=parse(String(q.body.url||''));if(!u)return s.status(400).json({error:'invalid_url'});
 const out={url:u.href,checked:[],failed:[]};
 try{const ips=await safeIps(u.hostname);if(!ips)return s.status(400).json({error:'blocked_target'});out.dns={ips};out.checked.push('dns')}catch{out.failed.push('dns')}
 if(q.body.redirects){try{out.redirects=await redirects(u.href);out.checked.push('redirects')}catch{out.failed.push('redirects')}}
 out.providers={};
 if(q.body.share===true){for(const[n,f]of[['gsb',gsb],['vt',vt]]){try{out.providers[n]=await f(u.href)}catch{out.providers[n]={status:'error'}}if(out.providers[n].status==='ok')out.checked.push(n);else if(out.providers[n].status==='error')out.failed.push(n)}}
 else out.providers={gsb:{status:'skipped_no_consent'},vt:{status:'skipped_no_consent'}};
 const p=out.providers;out.confirmed=!!((p.gsb&&p.gsb.matches&&p.gsb.matches.length)||(p.vt&&p.vt.malicious>0));
 db.prepare('INSERT INTO scans(url,t,result) VALUES(?,?,?)').run(u.href,Date.now(),JSON.stringify(out));s.json(out)});
app.use((e,q,s,n)=>{console.error(e.message);s.status(500).json({error:'server_error'})});
app.listen(process.env.PORT||3000,()=>console.log('ORYA backend on',process.env.PORT||3000));
