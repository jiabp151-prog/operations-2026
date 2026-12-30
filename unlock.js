'use strict';
const form=document.getElementById('form'),input=document.getElementById('password'),submit=document.getElementById('submit'),msg=document.getElementById('message'),gate=document.getElementById('gate'),app=document.getElementById('app'),lock=document.getElementById('lock');
let current=null;const scope=new URL('./',location.href);const enc=new TextEncoder();
const workerReady=(async()=>{if(!('serviceWorker'in navigator)||!crypto.subtle)throw Error('Для открытия необходим современный браузер с HTTPS.');const reg=await navigator.serviceWorker.register('./sw.js',{scope:'./',updateViaCache:'none'});await navigator.serviceWorker.ready;return reg.active||reg.waiting||reg.installing})();
workerReady.catch(e=>{msg.textContent=e.message;submit.disabled=true});
async function fetchBytes(name){const r=await fetch(new URL(name,scope),{cache:'no-store',credentials:'same-origin'});if(!r.ok)throw Error('Не удалось загрузить защищённые данные.');return new Uint8Array(await r.arrayBuffer())}
async function decrypt(key,data,aad){return crypto.subtle.decrypt({name:'AES-GCM',iv:data.slice(0,12),additionalData:enc.encode(aad)},key,data.slice(12))}
async function send(worker,type,session){return new Promise((resolve,reject)=>{const channel=new MessageChannel(),timer=setTimeout(()=>reject(Error('Не удалось открыть защищённый отчёт.')),10000);channel.port1.onmessage=e=>{clearTimeout(timer);if(e.data.ok)resolve();else reject(Error('Не удалось открыть защищённый отчёт.'))};worker.postMessage({type,...session},[channel.port2])})}
navigator.serviceWorker?.addEventListener('message',e=>{if(e.data?.type==='need-session'&&current&&current.sid===e.data.sid)e.source.postMessage({type:'restore',...current})});
form.addEventListener('submit',async e=>{e.preventDefault();if(!input.value||submit.disabled)return;submit.disabled=true;msg.textContent='Проверяю пароль…';let pass=input.value;input.value='';
 try{const worker=await workerReady;const conf=JSON.parse(new TextDecoder().decode(await fetchBytes('config.json')));if(conf.v!==1||conf.iterations!==1200000)throw Error('Некорректная версия защищённого отчёта.');
 const base=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);pass='';
 const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:Uint8Array.from(atob(conf.salt),x=>x.charCodeAt(0)),iterations:conf.iterations,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
 const cipher=await fetchBytes('manifest.bin');let manifest;try{manifest=JSON.parse(new TextDecoder().decode(await decrypt(key,cipher,'manifest-v1')))}catch{throw Error('Неверный пароль. Попробуйте ещё раз.')}
 if(manifest.schema!==1||!manifest.files['index.html'])throw Error('Не удалось прочитать отчёт.');
 const sid=Array.from(crypto.getRandomValues(new Uint8Array(24)),x=>x.toString(16).padStart(2,'0')).join('');current={sid,key,manifest};
 await send(worker,'unlock',current);
 app.src=new URL('session/'+sid+'/index.html',scope).href+(location.hash||'#year');app.hidden=false;gate.hidden=true;lock.hidden=false;msg.textContent='';
 }catch(err){current=null;app.hidden=true;gate.hidden=false;msg.textContent=err.message||'Не удалось открыть отчёт.';input.focus()}finally{pass='';submit.disabled=false}
});
function lockIt(){if(current){const sid=current.sid;workerReady.then(w=>w.postMessage({type:'lock',sid})).catch(()=>{});current=null}app.src='about:blank';app.hidden=true;lock.hidden=true;gate.hidden=false;input.value='';input.focus()}
lock.addEventListener('click',lockIt);
window.addEventListener('pagehide',()=>{if(current){const sid=current.sid;navigator.serviceWorker.controller?.postMessage({type:'lock',sid});current=null}});
