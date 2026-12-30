'use strict';
let bundlePromise=null;
const sessions=new Map(),pending=new Map(), enc=new TextEncoder(),base=self.registration.scope,prefix=new URL('session/',base).pathname;
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
const sidOK=s=>typeof s==='string'&&/^[a-f0-9]{48}$/.test(s);
self.addEventListener('message',e=>{
 const m=e.data;if(!m||!sidOK(m.sid))return;
 if(m.type==='lock'){sessions.delete(m.sid);return}
 if(!['unlock','restore'].includes(m.type)||m.manifest?.schema!==1||!(m.key instanceof CryptoKey))return;
 // Key and manifest are held only in service worker memory.
 sessions.set(m.sid,{key:m.key,manifest:m.manifest,client:e.source?.id});
 if(pending.has(m.sid)){pending.get(m.sid)(sessions.get(m.sid));pending.delete(m.sid)}
 e.ports[0]?.postMessage({ok:true});
});
async function sessionFor(sid){
 if(sessions.has(sid))return sessions.get(sid);
 const clients=await self.clients.matchAll({type:'window',includeUncontrolled:true});
 return new Promise(resolve=>{let timer;pending.set(sid,x=>{clearTimeout(timer);resolve(x)});timer=setTimeout(()=>{pending.delete(sid);resolve(null)},1800);
  for(const client of clients){const u=new URL(client.url);if(u.origin===new URL(base).origin&&(u.pathname===new URL(base).pathname||u.pathname===new URL('index.html',base).pathname))client.postMessage({type:'need-session',sid})}
 });
}
const reject=()=>new Response('Отчёт закрыт. Откройте главную страницу и введите пароль.',{status:403,headers:{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}});
self.addEventListener('fetch',e=>{
 const url=new URL(e.request.url);if(url.origin!==new URL(base).origin||!url.pathname.startsWith(prefix))return;
 e.respondWith((async()=>{
 try{const rest=url.pathname.slice(prefix.length),slash=rest.indexOf('/');if(slash<0)return reject();const sid=rest.slice(0,slash),rel=decodeURIComponent(rest.slice(slash+1))||'index.html';
 if(!sidOK(sid)||rel.includes('..')||rel.startsWith('/'))return reject();
 const s=await sessionFor(sid);if(!s)return reject();
 const file=Object.hasOwn(s.manifest.files,rel)?s.manifest.files[rel]:null;if(!file||!Number.isSafeInteger(file.offset)||!Number.isSafeInteger(file.length)||file.offset<0||file.length<28)return new Response('Not found',{status:404});
 if(!bundlePromise)bundlePromise=fetch(new URL('data.bin',base),{cache:'no-store'}).then(response=>{if(!response.ok)throw Error('Файл недоступен');return response.arrayBuffer()}).catch(e=>{bundlePromise=null;throw e});
 const bundle=await bundlePromise;if(file.offset+file.length>bundle.byteLength)return reject();const bytes=new Uint8Array(bundle,file.offset,file.length),decrypted=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12),additionalData:enc.encode(rel)},s.key,bytes.slice(12));
 const body=file.gzip?new Response(decrypted).body.pipeThrough(new DecompressionStream('gzip')):decrypted;
 return new Response(body,{status:200,headers:{'Content-Type':file.mime,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'}});
 }catch{return reject()}
 })());
});
