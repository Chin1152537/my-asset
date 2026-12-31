/* Encrypted storage for My Asset. Nothing leaves this device unless Google sync is turned on; then only encrypted data does.
   - One random 256-bit data key (DEK) encrypts every document with AES-GCM; the document's path is authenticated, so records cannot be swapped.
   - The DEK is stored only wrapped: once by a key derived from the password, once by one derived from the recovery key (PBKDF2-SHA256).
   - The password, the recovery key and the DEK are never written anywhere. Without one of the two keys the data cannot be opened. */
(()=>{'use strict';
const DB='myasset-vault', ITER=600000, enc=new TextEncoder(), dec=new TextDecoder(), rnd=n=>crypto.getRandomValues(new Uint8Array(n)), clone=v=>v===undefined?v:JSON.parse(JSON.stringify(v));
let idb, dek=null, mem=new Map(), subs=[], keys=null, ready, readyP=new Promise(r=>ready=r), last=Date.now(), chan=null;
const open=()=>new Promise((ok,no)=>{ const r=indexedDB.open(DB,2); r.onupgradeneeded=()=>['meta','docs','base'].forEach(n=>{ if(!r.result.objectStoreNames.contains(n)) r.result.createObjectStore(n); }); r.onsuccess=()=>ok(r.result); r.onerror=()=>no(r.error); r.onblocked=()=>no(new Error('blocked')); });
// resolves only when the transaction is committed
const tx=(st,mode,fn)=>new Promise((ok,no)=>{ const t=idb.transaction(st,mode); let out; const q=fn(t); if(q) q.onsuccess=()=>{ out=q.result; }; t.oncomplete=()=>ok(out); t.onerror=t.onabort=()=>no(t.error||new Error('storage')); });
const kek=async(secret,salt,iter)=>crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:iter},await crypto.subtle.importKey('raw',enc.encode(secret),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
async function wrap(raw,secret,tag){ const salt=rnd(16), iv=rnd(12); return {salt,iv,iter:ITER,ct:await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(tag)},await kek(secret,salt,ITER),raw)}; }
async function unwrap(w,secret,tag){ return crypto.subtle.decrypt({name:'AES-GCM',iv:w.iv,additionalData:enc.encode(tag)},await kek(secret,w.salt,w.iter),w.ct); }
const useRaw=raw=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
async function seal(path,data){ const iv=rnd(12); return {iv,ct:await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(path)},dek,enc.encode(JSON.stringify(data)))}; }
async function unseal(path,r){ return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:r.iv,additionalData:enc.encode(path)},dek,r.ct))); }
const ABC='ABCDEFGHJKLMNPQRSTUVWXYZ23456789', newRec=()=>{ const b=rnd(25); return [...b].map(x=>ABC[x%32]).join('').match(/.{5}/g).join('-'); }, normRec=t=>String(t||'').toUpperCase().replace(/[^A-Z2-9]/g,'').replace(/(.{5})(?=.)/g,'$1-');

/* the document API the app already uses */
let queue=Promise.resolve(); const serial=f=>{ const p=queue.then(f); queue=p.catch(()=>{}); return p; };
const tell=path=>{ if(chan) chan.postMessage({path}); };
const put=(path,data)=>serial(async()=>{ if(!dek) throw new Error('locked'); const v=clone(data), r=await seal(path,v); await tx('docs','readwrite',t=>t.objectStore('docs').put(r,path)); mem.set(path,v); mark(path); tell(path); });
const isObj=v=>v&&typeof v==='object'&&!Array.isArray(v), merge=(a,b)=>{ const o=Object.assign({},a); for(const k in b) o[k]=isObj(b[k])&&isObj(o[k])?merge(o[k],b[k]):b[k]; return o; };
const mark=path=>{ if(dev.email&&synced(path)) dirtyAt=dirtyAt||Date.now(); };
const snap=path=>{ const v=mem.get(path); return {id:path.split('/').pop(),exists:v!==undefined,data:()=>clone(v),metadata:{fromCache:false}}; };
const need=()=>{ if(!dek) throw new Error('locked'); };
const db={
  doc:path=>({ get:async()=>{ need(); return snap(path); }, set:data=>put(path,data), update:async patch=>{ need(); if(!mem.has(path)) throw new Error('not-found'); return put(path,merge(mem.get(path),clone(patch))); },
    delete:()=>serial(async()=>{ need(); await tx('docs','readwrite',t=>t.objectStore('docs').delete(path)); mem.delete(path); mark(path); tell(path); }) }),
  collection:c=>({ get:async()=>{ need(); return {docs:[...mem.keys()].filter(k=>k.startsWith(c+'/')&&k.split('/').length===2).sort().map(snap)}; }, onSnapshot:f=>{ const s=[c,f]; subs.push(s); return ()=>{ subs=subs.filter(x=>x!==s); }; } })
};
// another tab of the same app changed a document
async function heard(path){ if(!dek||typeof path!=='string') return; const r=await tx('docs','readonly',t=>t.objectStore('docs').get(path)); if(r) mem.set(path,await unseal(path,r)); else mem.delete(path); subs.filter(s=>path.startsWith(s[0]+'/')).forEach(s=>s[1]()); }

async function enter(raw){
  dek=await useRaw(raw); const ks=await tx('docs','readonly',t=>t.objectStore('docs').getAllKeys()), vs=await tx('docs','readonly',t=>t.objectStore('docs').getAll()); mem=new Map(); for(let i=0;i<ks.length;i++) mem.set(ks[i],await unseal(ks[i],vs[i]));
  listen(); }
function listen(){ last=Date.now(); if(chan) return;
  if('BroadcastChannel' in window){ chan=new BroadcastChannel(DB); chan.onmessage=e=>{ if(e.data&&e.data.lock) location.reload(); else heard(e.data&&e.data.path).catch(console.error); }; }
}
async function create(pw,goog){ const raw=rnd(32), rec=newRec(); keys={v:1,kt:Date.now(),pw:await wrap(raw,pw,'pw'),rec:await wrap(raw,rec,'rec'),mins:15}; if(goog) keys.goog=await wrap(raw,goog,'goog'); await tx(['meta','docs'],'readwrite',t=>{ t.objectStore('docs').clear(); t.objectStore('meta').put(keys,'keys'); }); await enter(raw); raw.fill(0); return rec; }
const unlock=async pw=>enter(await unwrap(keys.pw,pw,'pw'));
async function rewrap(oldSecret,by,newPw,withRec){ const raw=new Uint8Array(await unwrap(keys[by],oldSecret,by)), next=Object.assign({},keys,{kt:Date.now()}); let rec=''; if(newPw) next.pw=await wrap(raw,newPw,'pw'); if(withRec){ rec=newRec(); next.rec=await wrap(raw,rec,'rec'); } await tx('meta','readwrite',t=>t.objectStore('meta').put(next,'keys')); keys=next; if(!dek) await enter(raw); raw.fill(0); if(dev.email) dirtyAt=dirtyAt||Date.now(); return rec; }
/* ---- Google: sign-in, sync and password recovery. Lives inside vault.js (shares its closure).
   Everything goes to the hidden app folder of the signed-in person's own Drive; the app's owner cannot reach it.
   Each sync that has news writes a NEW state file naming the file(s) it was built from, so two devices never overwrite each other:
   files nobody was built from are "heads"; several heads are merged. Merging is three-way, against the newest state both sides grew from: the last synced copy only when the other file
   was built on it; after two uploads that did not see each other it is an older file. */
const CFG=window.MYASSET_CONFIG||{}, GID=String(CFG.googleClientId||''), API='https://www.googleapis.com/', SCOPE='https://www.googleapis.com/auth/drive.appdata', KEEP=30;
let dev={}, tok=null, st={busy:false,msg:'',err:''}, dirtyAt=0, lastPoll=0, watchers=[], pendingGoog=null;
const b64=u=>{ u=new Uint8Array(u); let s=''; for(let i=0;i<u.length;i+=8192) s+=String.fromCharCode.apply(null,u.subarray(i,i+8192)); return btoa(s); }, un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const packKeys=k=>JSON.parse(JSON.stringify(k,(n,v)=>v instanceof ArrayBuffer||v instanceof Uint8Array?{b:b64(v)}:v)), openKeys=k=>JSON.parse(JSON.stringify(k),(n,v)=>v&&typeof v==='object'&&typeof v.b==='string'&&Object.keys(v).length===1?un64(v.b):v);
const say=(msg,e)=>{ st.msg=msg||''; st.err=e||''; watchers.forEach(f=>f()); }, saveDev=()=>tx('meta','readwrite',t=>t.objectStore('meta').put(dev,'dev'));
const live=()=>tok&&tok.until>Date.now()+60000;
let gsi; const loadGsi=()=>gsi=gsi||new Promise((ok,no)=>{ const s=document.createElement('script'); s.src='https://accounts.google.com/gsi/client'; s.async=true; s.onload=()=>ok(window.google.accounts.oauth2); s.onerror=()=>{ gsi=null; s.remove(); no(Object.assign(new Error('gsi'),{say:'ติดต่อ Google ไม่ได้ ตรวจอินเทอร์เน็ตแล้วลองใหม่'})); }; document.head.append(s); });
// must run from a click: Google opens its own window
async function signGoogle(){
  if(!GID) fail('ยังไม่ได้ตั้งค่า Google สำหรับแอปนี้'); if(live()) return tok; const o=await loadGsi();
  const r=await new Promise((ok,no)=>{ const c=o.initTokenClient({client_id:GID,scope:'openid email '+SCOPE,login_hint:dev.email||undefined,callback:x=>x&&x.access_token?ok(x):no(Object.assign(new Error('denied'),{say:'ยังไม่ได้อนุญาตให้แอปใช้ Google Drive'})),error_callback:e=>no(Object.assign(new Error((e&&e.type)||'popup'),{say:e&&e.type==='popup_closed'?'ปิดหน้าต่าง Google ก่อนเสร็จ':'เปิดหน้าต่าง Google ไม่ได้ อนุญาต popup แล้วลองใหม่'}))}); c.requestAccessToken({prompt:dev.email?'':'select_account'}); });
  if(!String(r.scope||'').split(' ').includes(SCOPE)) fail('ยังไม่ได้อนุญาตให้แอปใช้ Google Drive');
  tok={t:r.access_token,until:Date.now()+(Number(r.expires_in)||3600)*1000}; const u=await call('oauth2/v3/userinfo'), mail=String(u.email||'').toLowerCase();
  if(dev.email&&dev.email!==mail){ tok=null; fail('บัญชี Google นี้ไม่ใช่บัญชีที่ผูกไว้กับเครื่องนี้'); } tok.email=mail; return tok;
}
async function call(path,o){ if(!tok) throw Object.assign(new Error('auth'),{code:401}); const r=await fetch(API+path,Object.assign({},o,{credentials:'omit',cache:'no-store',headers:Object.assign({Authorization:'Bearer '+tok.t},(o||{}).headers)})); if(r.status===401||r.status===403&&/insufficient|auth/i.test(await r.clone().text())){ tok=null; throw Object.assign(new Error('auth'),{code:401}); } if(!r.ok) throw Object.assign(new Error('drive '+r.status),{code:r.status}); return r.status===204?null:(o||{}).raw?r.text():r.json(); }
async function files(){ let out=[], page=''; do{ const r=await call('drive/v3/files?spaces=appDataFolder&pageSize=200&orderBy=createdTime%20desc&fields=nextPageToken,files(id,name,createdTime,appProperties)'+(page?'&pageToken='+encodeURIComponent(page):'')); out=out.concat(r.files||[]); page=r.nextPageToken; }while(page); return out; }
const states=l=>l.filter(f=>f.name==='myasset-state.json'), heads=l=>{ const s=states(l), used=new Set(s.flatMap(f=>Object.values(f.appProperties||{}))); return s.filter(f=>!used.has(f.id)); };
// every state a file was built from, itself included (parents that were already trimmed are listed too)
function lineage(l,ids){ const by=new Map(l.map(f=>[f.id,f])), out=new Set(), q=ids.filter(Boolean).slice(); while(q.length){ const i=q.pop(); if(out.has(i)) continue; out.add(i); const f=by.get(i); if(f) q.push(...Object.values(f.appProperties||{})); } return out; }
const read=async id=>JSON.parse(await call('drive/v3/files/'+encodeURIComponent(id)+'?alt=media',{raw:true})), drop=id=>call('drive/v3/files/'+encodeURIComponent(id),{method:'DELETE'}).catch(e=>{ if(e.code!==404) throw e; });
async function send(name,obj,parents){ const cut='x'+b64(rnd(12)).replace(/\W/g,''), P={}; (parents||[]).slice(0,8).forEach((p,i)=>P['p'+i]=p); const body='--'+cut+'\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'+JSON.stringify({name,parents:['appDataFolder'],appProperties:P})+'\r\n--'+cut+'\r\nContent-Type: application/json\r\n\r\n'+JSON.stringify(obj)+'\r\n--'+cut+'--'; return (await call('upload/drive/v3/files?uploadType=multipart&fields=id',{method:'POST',headers:{'Content-Type':'multipart/related; boundary='+cut},body})).id; }

const canon=v=>Array.isArray(v)?v.map(canon):v&&typeof v==='object'?Object.keys(v).sort().reduce((o,k)=>(v[k]===undefined||(o[k]=canon(v[k])),o),{}):v, js=v=>JSON.stringify(canon(v===undefined?null:v)), same=(a,b)=>js(a)===js(b), r2=v=>Math.round(v*100)/100;
const synced=p=>!p.startsWith('backups/'), localDocs=()=>{ const o={}; mem.forEach((v,k)=>{ if(synced(k)) o[k]=v; }); return o; };
async function packState(docs){ const o={}; for(const p in docs){ const s=await seal(p,docs[p]); o[p]={iv:b64(s.iv),ct:b64(s.ct)}; } const m=await seal('#manifest',{paths:Object.keys(docs).sort(),at:Date.now()}); return {app:'myasset-sync',v:1,keys:packKeys(Object.assign({},keys,{mins:undefined})),man:{iv:b64(m.iv),ct:b64(m.ct)},docs:o}; }
// throws OperationError when the state was made with another data key
async function openState(s){ if(!s||s.app!=='myasset-sync'||s.v!==1) throw new Error('format'); const f=x=>({iv:un64(x.iv),ct:un64(x.ct)}), man=await unseal('#manifest',f(s.man)), out={}; if(!same(man.paths,Object.keys(s.docs).sort())) throw new Error('incomplete'); for(const p of man.paths) out[p]=await unseal(p,f(s.docs[p])); return out; }

/* three-way merge */
const idOf=x=>x&&typeof x==='object'?(x.id!=null?'i'+x.id:x.no!=null?'n'+x.no:x.k!=null?'k'+x.k:x.name!=null?'m'+x.name:null):null, keyed=a=>{ const k=a.map(idOf); return k.every(x=>x!=null)&&new Set(k).size===k.length; };
function m3(b,a,r,path,log){
  if(same(a,r)||same(b,r)) return a; if(same(b,a)) return r; if(a===undefined) return r; if(r===undefined) return a; // changed on one side, deleted on the other: keep the change
  if(isObj(a)&&isObj(r)){ const B=isObj(b)?b:{}, o={}; [...new Set([...Object.keys(a),...Object.keys(r)])].forEach(k=>{ const v=m3(B[k],a[k],r[k],path+'/'+k,log); if(v!==undefined) o[k]=v; }); return o; }
  if(Array.isArray(a)&&Array.isArray(r)){ const B=Array.isArray(b)?b:[]; if(keyed(a)&&keyed(r)&&keyed(B)){ const M=l=>new Map(l.map(x=>[idOf(x),x])), mb=M(B), ma=M(a), mr=M(r); return [...new Set([...ma.keys(),...mr.keys()])].map(k=>m3(mb.get(k),ma.get(k),mr.get(k),path+'/'+k,log)).filter(x=>x!==undefined); }
    if([a,r,B].every(l=>l.every(x=>typeof x!=='object'))) return [...new Set([...a,...r])].filter(x=>!(B.includes(x)&&(!a.includes(x)||!r.includes(x)))); }
  if(!/updatedAt$|\/at$|lastBackup$/.test(path)) log.push(path); else return String(a)>String(r)?a:r; return a;
}
/* Totals are not merged as numbers: the same imported item may exist on both sides. The part no item explains is merged, then items are added back. */
function mergeAll(B,A,R,log){
  const out={}; [...new Set([...Object.keys(A),...Object.keys(R)])].forEach(p=>{ const v=m3(B[p],A[p],R[p],p,log); if(v!==undefined) out[p]=v; });
  const n=v=>Number(v)||0, delta=(b,a,r)=>r2(a)===r2(r)?a:b===undefined?Math.max(a,r):b+(a-b)+(r-b), X=(D,k)=>((D['cashflow/'+k]||{}).xitems||[]).concat(((D['cashflow/months']||{})[k]||{}).xitems||[]), months=out['cashflow/months'];
  if(months) Object.keys(months).forEach(k=>['expense','income'].forEach(kind=>{ const sum=(D,f)=>(kind==='expense'?X(D,k).map(x=>[x.field,x.amount]):(((D['cashflow/months']||{})[k]||{}).items||[]).map(x=>[x.field,x.net])).reduce((t,x)=>x[0]===f?t+n(x[1]):t,0), tot=(D,f)=>{ const m=(D['cashflow/months']||{})[k]; return m?n((m[kind]||{})[f]):undefined; }, T=months[k][kind]; if(!isObj(T)) return;
    Object.keys(T).forEach(f=>{ const L=D=>{ const t=tot(D,f); return t===undefined?undefined:t-sum(D,f); }, a=L(A), r=L(R), b=L(B); T[f]=a===undefined||r===undefined?T[f]:Math.max(0,r2(delta(b,a,r)+sum(out,f))); }); }));
  const debts=(out['misc/liabilities']||{}).items; if(Array.isArray(debts)) debts.forEach((l,i)=>{ if(!l.id) return; const paid=D=>Object.keys(D).filter(p=>/^cashflow\/\d/.test(p)).reduce((t,p)=>t+(D[p].xitems||[]).reduce((s,x)=>x.dl===l.id?s+n(x.dlAmt):s,0),0), G=D=>{ const x=((D['misc/liabilities']||{}).items||[]).find(x=>x.id===l.id); return x?n(x.amount)+paid(D):undefined; }, a=G(A), r=G(R); if(a!==undefined&&r!==undefined) debts[i]=Object.assign({},l,{amount:Math.max(0,r2(delta(G(B),a,r)-paid(out)))}); });
  return {docs:out,log:log.filter(p=>!/^cashflow\/months\/[\d-]+\/(expense|income)\/|^misc\/liabilities\/.*\/amount$/.test(p))};
}
const getBase=async()=>{ const o={}, ks=await tx('base','readonly',t=>t.objectStore('base').getAllKeys()), vs=await tx('base','readonly',t=>t.objectStore('base').getAll()); for(let i=0;i<ks.length;i++) o[ks[i]]=await unseal(ks[i],vs[i]); return o; };
async function setBase(docs,extra){ const enc=[]; for(const p in docs) enc.push([p,await seal(p,docs[p])]); await tx(['base','meta'],'readwrite',t=>{ const s=t.objectStore('base'); s.clear(); enc.forEach(([p,r])=>s.put(r,p)); Object.assign(dev,extra); t.objectStore('meta').put(dev,'dev'); }); }
// replaces local documents in one transaction; false when something was saved meanwhile
const applyDocs=(docs,seen)=>serial(async()=>{ need(); if(seen!==undefined&&js(localDocs())!==seen) return false; const now=localDocs(), put=[], del=Object.keys(now).filter(p=>!(p in docs)); for(const p in docs) if(!same(now[p],docs[p])) put.push([p,clone(docs[p]),await seal(p,docs[p])]); if(!put.length&&!del.length) return true;
  await tx('docs','readwrite',t=>{ const s=t.objectStore('docs'); put.forEach(x=>s.put(x[2],x[0])); del.forEach(p=>s.delete(p)); }); put.forEach(x=>mem.set(x[0],x[1])); del.forEach(p=>mem.delete(p)); const ch=put.map(x=>x[0]).concat(del); ch.forEach(tell); subs.filter(s=>ch.some(p=>p.startsWith(s[0]+'/'))).forEach(s=>s[1]()); return true; });
const saveKeys=async k=>{ await tx('meta','readwrite',t=>t.objectStore('meta').put(k,'keys')); keys=k; };
async function takeKeys(s){ const k=openKeys(s.keys); if((k.kt||0)>(keys.kt||0)) await saveKeys(Object.assign(k,{mins:keys.mins})); }
const countItems=D=>Object.keys(D).reduce((t,p)=>t+((D[p].xitems||D[p].items||[]).length||0),0);

async function syncNow(){
  if(!dev.email||!dek||st.busy) return; if(!live()){ say('','tap'); return; } st.busy=true; say('กำลัง sync…');
  try{ dev=await tx('meta','readonly',t=>t.objectStore('meta').get('dev'))||{}; keys=await tx('meta','readonly',t=>t.objectStore('meta').get('keys')); if(!dev.email){ st.busy=false; return say(''); } // another tab may have synced
    for(let go=0;go<4;go++){
    const list=await files(), H=heads(list), hs=H.map(f=>f.id), before=js(localDocs()), local=JSON.parse(before), mine=dev.head?await getBase():{}, S0=states(list), anc=[dev.head]; let log=[], docs=local, fresh=[];
    if(H.length&&!dev.head&&countItems(local)){ st.busy=false; return say('','choose'); }
    for(const id of hs.filter(x=>x!==dev.head)){ const s=await read(id); let D; try{ D=await openState(s); }catch(e){ if(e&&e.name==='OperationError'){ st.busy=false; return say('','otherkey'); } throw e; } await takeKeys(s);
      const L=lineage(S0,anc), O=lineage(S0,[id]); let base=mine; if(dev.head&&(fresh.length||S0.some(f=>f.id===dev.head)&&!O.has(dev.head))){ const c=S0.find(f=>L.has(f.id)&&O.has(f.id)); if(!c||c.id!==dev.head) base=c?await openState(await read(c.id)):fresh.length?mine:{}; }
      anc.push(id); const m=mergeAll(base,docs,D,log); docs=m.docs; log=m.log; fresh.push(D); }
    const lost=countItems(local)-countItems(docs); if((log.length||lost>10)&&typeof window.takeSnapshot==='function'){ await window.takeSnapshot('ก่อน sync'); }
    if(!await applyDocs(docs,before)) continue; // saved while syncing: start over
    const keyNews=dev.kt!==(keys.kt||0), only=hs.length===1&&(fresh.length?same(fresh[0],docs):same(mine,docs)); let head=hs[0];
    if(!only||keyNews) head=await send('myasset-state.json',await packState(docs),hs);
    await setBase(docs,{head,kt:keys.kt||0,at:Date.now(),clash:log.length?log.slice(0,20):undefined}); dirtyAt=0; const old=states(list).filter(f=>!hs.includes(f.id)).slice(KEEP); for(const f of old) await drop(f.id);
    lastPoll=Date.now(); st.busy=false; return say(''); } throw new Error('busy'); }
  catch(e){ st.busy=false; console.warn('sync',e); say('',e&&e.code===401?'tap':!navigator.onLine||e instanceof TypeError?'offline':'fail'); }
}
const appBusy=()=>typeof window.liveBusy==='function'&&window.liveBusy();
setInterval(()=>{ if(!dek||!dev.email||st.busy||!live()||document.hidden||!navigator.onLine||appBusy()||['choose','otherkey'].includes(st.err)) return; if((dirtyAt&&Date.now()-dirtyAt>4000)||Date.now()-lastPoll>60000){ lastPoll=Date.now(); syncNow(); } },2000);

/* recovery through Google: a random secret in the same hidden folder opens a third copy of the data key */
const RF='myasset-recovery.json';
async function googSecret(){ const f=(await files()).filter(x=>x.name===RF); for(const x of f){ const r=await read(x.id); if(r&&typeof r.s==='string') return r.s; } return ''; }
async function newestKeys(){ let k=keys; for(const f of heads(await files())){ const o=openKeys((await read(f.id)).keys); if(!k||(o.kt||0)>(k.kt||0)) k=o; } return k; }
const S={ configured:!!GID, status:()=>Object.assign({email:dev.email||'',at:dev.at||0,clash:dev.clash||null,live:!!live(),dirty:!!dirtyAt,recover:!!(keys&&keys.goog)},st), watch:f=>watchers.push(f), now:async()=>{ await signGoogle(); return syncNow(); },
  connect:async()=>{ const g=await signGoogle(); dev.email=g.email; await saveDev(); await syncNow(); },
  // this device's data replaces what is in Drive (older files stay as history)
  replace:async()=>{ await signGoogle(); const hs=heads(await files()).map(f=>f.id), docs=localDocs(), id=await send('myasset-state.json',await packState(docs),hs); await setBase(docs,{head:id,kt:keys.kt||0,at:Date.now()}); say(''); },
  // Drive's data replaces this device's
  adopt:async pw=>{ await signGoogle(); const H=heads(await files()); if(!H.length) fail('ไม่พบข้อมูลใน Drive'); await adoptFrom(H,await read(H[0].id),pw,'pw'); },
  recoverOn:async pw=>{ await signGoogle(); const raw=await unwrap(keys.pw,pw,'pw'), s=b64(rnd(32)), w=await wrap(raw,s,'goog'); for(const f of (await files()).filter(x=>x.name===RF)) await drop(f.id); await send(RF,{app:'myasset-recovery',s}); await saveKeys(Object.assign({},keys,{goog:w,kt:Date.now()})); await syncNow(); },
  recoverOff:async()=>{ await signGoogle(); for(const f of (await files()).filter(x=>x.name===RF)) await drop(f.id); const k=Object.assign({},keys,{kt:Date.now()}); delete k.goog; await saveKeys(k); await syncNow(); },
  off:async wipe=>{ if(wipe){ await signGoogle(); for(const f of await files()) await drop(f.id); } if(tok&&window.google) try{ window.google.accounts.oauth2.revoke(tok.t,()=>{}); }catch(e){} tok=null; dev={}; await tx(['base','meta'],'readwrite',t=>{ t.objectStore('base').clear(); t.objectStore('meta').put(dev,'dev'); }); const k=Object.assign({},keys,{kt:Date.now()}); delete k.goog; await saveKeys(k); say(''); } };
async function adoptFrom(H,s,secret,by){ const k=openKeys(s.keys); let raw; try{ raw=new Uint8Array(await unwrap(k[by],secret,by)); }catch(e){ if(e&&e.name==='OperationError') fail(by==='pw'?'รหัสผ่านไม่ถูกต้อง':'กู้ด้วยบัญชีนี้ไม่ได้ ใช้ recovery key แทน'); throw e; }
  const key=await useRaw(raw), was=dek; dek=key; let docs; try{ docs=await openState(s); }catch(e){ dek=was; throw e; } const enc=[]; for(const p in docs) enc.push([p,await seal(p,docs[p])]); const nk=Object.assign(k,{mins:keys?keys.mins:15}); dev={email:tok.email,head:H[0].id,kt:k.kt||0,at:Date.now()};
  await tx(['docs','base','meta'],'readwrite',t=>{ const d=t.objectStore('docs'), b=t.objectStore('base'); d.clear(); b.clear(); enc.forEach(([p,r])=>{ d.put(r,p); b.put(r,p); }); t.objectStore('meta').put(nk,'keys'); t.objectStore('meta').put(dev,'dev'); }); keys=nk; mem=new Map(Object.entries(docs)); return raw; }

const host={
  sync:S,
  use:async n=>n==='db'?(await readyP,db):n==='downloads'?{save:async o=>{ const a=document.createElement('a'), u=URL.createObjectURL(o.data); a.href=u; a.download=o.filename; document.body.append(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(u),60000); }}:null,
  lock:()=>{ dek=null; mem.clear(); try{ if(chan) chan.postMessage({lock:1}); }catch(e){} location.reload(); },
  mins:()=>keys?keys.mins:15, setMins:async m=>{ const next=Object.assign({},keys,{mins:m}); await tx('meta','readwrite',t=>t.objectStore('meta').put(next,'keys')); keys=next; },
  changePw:(o,n)=>rewrap(o,'pw',n,false), newRecovery:pw=>rewrap(pw,'pw',null,true), persisted:async()=>navigator.storage&&navigator.storage.persisted?navigator.storage.persisted():false
};
window.VAULT=host;

/* screens */
const T={th:{},en:{"เริ่มใช้งาน": "Get started", "ผูกกับบัญชี Google ของคุณ เพื่อใช้หลายเครื่องและกู้รหัสผ่านได้ ข้อมูลเข้ารหัสก่อนส่งขึ้น Drive ของคุณเอง": "Link your own Google account to use several devices and recover your password. Data is encrypted before it goes to your own Drive.", "ดำเนินการต่อด้วย Google": "Continue with Google", "ใช้เฉพาะเครื่องนี้ ไม่ผูกบัญชี": "This device only, no account", "พบข้อมูลของคุณ": "We found your data", "เปิดข้อมูล": "Open", "กู้ด้วย Google": "Recover with Google", "ใช้ recovery key แทน": "Use the recovery key instead", "กู้ด้วยบัญชีนี้ไม่ได้ ใช้ recovery key แทน": "This account cannot recover it. Use the recovery key", "ติดต่อ Google ไม่ได้ ตรวจอินเทอร์เน็ตแล้วลองใหม่": "Cannot reach Google. Check the connection and try again", "ยังไม่ได้ตั้งค่า Google สำหรับแอปนี้": "Google is not set up for this app yet", "ยังไม่ได้อนุญาตให้แอปใช้ Google Drive": "Permission to use Google Drive was not given", "ปิดหน้าต่าง Google ก่อนเสร็จ": "The Google window was closed", "เปิดหน้าต่าง Google ไม่ได้ อนุญาต popup แล้วลองใหม่": "The Google window could not open. Allow pop-ups and try again", "บัญชี Google นี้ไม่ใช่บัญชีที่ผูกไว้กับเครื่องนี้": "This is not the Google account linked to this device", "ไม่พบข้อมูลใน Drive": "No data found in Drive",'กำลังเปิด…':'Opening…','ตั้งรหัสผ่าน':'Create a password','รหัสผ่านนี้ใช้เข้ารหัสข้อมูลทั้งหมดในเครื่องนี้ ไม่มีใครรีเซ็ตให้ได้':'This password encrypts everything on this device. Nobody can reset it for you.','รหัสผ่าน (อย่างน้อย 10 ตัว)':'Password (at least 10 characters)','รหัสผ่านอีกครั้ง':'Password again','ต่อไป':'Next','รหัสผ่านต้องยาวอย่างน้อย 10 ตัว':'Use at least 10 characters','รหัสผ่านสองช่องไม่ตรงกัน':'The two passwords do not match','เก็บ recovery key นี้ไว้นอกเครื่อง':'Keep this recovery key somewhere else','ใช้เปิดข้อมูลเมื่อลืมรหัสผ่าน จะแสดงครั้งนี้ครั้งเดียว ถ้าหายทั้งสองอย่าง ข้อมูลจะเปิดไม่ได้อีก':'It opens your data if you forget the password. It is shown only once. If you lose both, the data cannot be opened again.','คัดลอก':'Copy','คัดลอกแล้ว':'Copied','เก็บแล้ว ไปต่อ':'Saved, continue','เริ่มจากอะไร':'How do you want to start?','เริ่มจากว่างเปล่า':'Start empty','ลองด้วยข้อมูลสมมติ':'Try with made-up data','นำข้อมูลจากไฟล์ backup':'Bring data from a backup file','เข้าสู่ระบบ':'Sign in','รหัสผ่าน':'Password','ลืมรหัสผ่าน':'Forgot password','กลับ':'Back','รหัสผ่านไม่ถูกต้อง':'Wrong password','Recovery key':'Recovery key','ตั้งรหัสผ่านใหม่':'Set a new password','Recovery key ไม่ถูกต้อง':'Wrong recovery key','ไฟล์นี้มีรหัสผ่าน':'This file has a password','รหัสผ่านของไฟล์':'File password','เปิดไฟล์':'Open file','ไฟล์นี้ไม่ใช่ backup ของ My Asset':'This is not a My Asset backup','รหัสผ่านไม่ถูกต้อง หรือไฟล์เสียหาย':'Wrong password, or the file is damaged','เครื่องนี้เก็บข้อมูลแบบเข้ารหัสไม่ได้ ลองเปิดผ่าน https หรือเลิกใช้โหมดส่วนตัว':'This browser cannot keep encrypted data. Open the app over https, or leave private browsing.','บันทึกไม่สำเร็จ ลองใหม่อีกครั้ง':'Could not save. Try again.','ลบข้อมูลในเครื่องนี้แล้วเริ่มใหม่':'Erase this device and start again','กดอีกครั้งเพื่อลบข้อมูลทั้งหมดในเครื่องนี้':'Press again to erase everything on this device'}};
let lang='th'; try{ if(localStorage.getItem('myasset-lang')==='en') lang='en'; }catch(e){}
const t=s=>T[lang][s]||s, el=(tag,p,...c)=>{ const n=document.createElement(tag); for(const k in p||{}) k in n&&k!=='list'?n[k]=p[k]:n.setAttribute(k,p[k]); n.append(...c.filter(x=>x!=null)); return n; };
let box; const err=m=>{ const e=box.querySelector('[role=alert]'); if(e){ e.textContent=t(m); e.hidden=!m; } };
function screen(title,sub,fields,go,act,...links){
  links=links.filter(Boolean); const f=el('form',{className:'lock-box',noValidate:true},el('div',{className:'mark'},'฿'),el('h2',{},t(title)),sub?el('p',{className:'cap'},t(sub)):null,...fields,el('p',{className:'scan-warn',hidden:true,role:'alert'}),go?el('button',{className:'btn',style:'width:100%;'},t(go)):null,...links);
  f.onsubmit=async e=>{ e.preventDefault(); const b=f.querySelector('button.btn'); if(!act||b.disabled) return; b.disabled=true; err(''); try{ await act(f); }catch(x){ console.error(x); err(x&&x.say||'บันทึกไม่สำเร็จ ลองใหม่อีกครั้ง'); } b.disabled=false; };
  const sw=el('button',{type:'button',className:'lock-link',style:'justify-self:center;'},lang==='th'?'English':'ไทย'); sw.onclick=()=>{ lang=lang==='th'?'en':'th'; try{ localStorage.setItem('myasset-lang',lang); }catch(e){} screen(title,sub,fields.map(x=>x.again?x.again():x),go,act,...links.map(x=>x.again?x.again():x)); }; f.append(sw);
  box.replaceChildren(f); const i=f.querySelector('input:not([type=file])'); if(i) setTimeout(()=>{ if(!f.contains(document.activeElement)) i.focus(); },50); // never pull the cursor out of a field someone already typed in
}
const field=(id,label,type,ac)=>{ const n=el('div',{className:'field'},el('label',{htmlFor:id},t(label)),el('input',{id,type,autocomplete:ac,autocapitalize:'none',spellcheck:false})); n.again=()=>field(id,label,type,ac); return n; }, link=(s,f)=>{ const b=el('button',{type:'button',className:'lock-link'},t(s)); b.onclick=()=>f(b); b.again=()=>link(s,f); return b; };
const val=id=>document.getElementById(id).value, fail=say=>{ throw Object.assign(new Error(say),{say}); }, two=()=>{ const a=val('v-new'); if(a.length<10) fail('รหัสผ่านต้องยาวอย่างน้อย 10 ตัว'); if(a!==val('v-new2')) fail('รหัสผ่านสองช่องไม่ตรงกัน'); return a; };
const pw2=()=>[field('v-new','รหัสผ่าน (อย่างน้อย 10 ตัว)','password','new-password'),field('v-new2','รหัสผ่านอีกครั้ง','password','new-password')];
function done(){ box.hidden=true; box.replaceChildren(); document.body.classList.remove('locked'); shell(false); ready(); }
const shell=x=>{ document.querySelector('.app-shell').inert=x; document.getElementById('modal-overlay').inert=x; };
const setup=()=>screen('ตั้งรหัสผ่าน','รหัสผ่านนี้ใช้เข้ารหัสข้อมูลทั้งหมดในเครื่องนี้ ไม่มีใครรีเซ็ตให้ได้',pw2(),'ต่อไป',async()=>{ const p=two(), r=await create(p,pendingGoog&&pendingGoog.s); if(navigator.storage&&navigator.storage.persist) navigator.storage.persist().catch(()=>{}); showRec(r,start); });
function showRec(r,next){ const k=el('p',{id:'rk',className:'rec-key',style:'margin:0;'},r), c=link('คัดลอก',async b=>{ try{ await navigator.clipboard.writeText(r); b.textContent=t('คัดลอกแล้ว'); }catch(e){ const s=getSelection(); s.selectAllChildren(k); } }); screen('เก็บ recovery key นี้ไว้นอกเครื่อง','ใช้เปิดข้อมูลเมื่อลืมรหัสผ่าน จะแสดงครั้งนี้ครั้งเดียว ถ้าหายทั้งสองอย่าง ข้อมูลจะเปิดไม่ได้อีก',[k,c],'เก็บแล้ว ไปต่อ',async()=>next()); }
async function fill(docs){ for(const p of Object.keys(docs)) await put(p,docs[p]); if(pendingGoog){ try{ await send(RF,{app:'myasset-recovery',s:pendingGoog.s}); dev.email=pendingGoog.email; await saveDev(); pendingGoog=null; await syncNow(); }catch(e){ console.error(e); st.err='fail'; } } done(); }
const plain=(s,f)=>{ const b=el('button',{type:'button',className:'btn secondary',style:'width:100%;'},t(s)); b.onclick=f; b.again=()=>plain(s,f); return b; };
// first run with Google available
const welcome=()=>screen('เริ่มใช้งาน','ผูกกับบัญชี Google ของคุณ เพื่อใช้หลายเครื่องและกู้รหัสผ่านได้ ข้อมูลเข้ารหัสก่อนส่งขึ้น Drive ของคุณเอง',[],'ดำเนินการต่อด้วย Google',async()=>{ const g=await signGoogle(), H=heads(await files()); if(H.length){ const s=await read(H[0].id); return found(g,H,s); } pendingGoog={email:g.email,s:b64(rnd(32))}; setup(); },plain('ใช้เฉพาะเครื่องนี้ ไม่ผูกบัญชี',()=>setup()));
const found=(g,H,s)=>screen('พบข้อมูลของคุณ',g.email,[field('v-pw','รหัสผ่าน','password','current-password')],'เปิดข้อมูล',async()=>{ await slow(); try{ await adoptFrom(H,s,val('v-pw'),'pw'); }catch(e){ if(e.say) bad++; throw e; } listen(); done(); syncNow(); },openKeys(s.keys).goog?link('ลืมรหัสผ่าน',()=>resetNew(H,s)):null,link('กลับ',welcome));
const resetNew=(H,s)=>screen('ตั้งรหัสผ่านใหม่',tok&&tok.email,pw2(),'ตั้งรหัสผ่านใหม่',async()=>{ const p=two(), g=await googSecret(); if(!g) fail('กู้ด้วยบัญชีนี้ไม่ได้ ใช้ recovery key แทน'); const raw=await adoptFrom(H,s,g,'goog'), rec=newRec(); await saveKeys(Object.assign({},keys,{kt:Date.now(),pw:await wrap(raw,p,'pw'),rec:await wrap(raw,rec,'rec')})); raw.fill(0); listen(); showRec(rec,()=>{ done(); syncNow(); }); },link('กลับ',()=>found(tok,H,s)));
const byGoogle=()=>screen('กู้ด้วย Google',dev.email,pw2(),'ตั้งรหัสผ่านใหม่',async()=>{ const p=two(); await signGoogle(); const s=await googSecret(), k=await newestKeys(); if(!s||!k.goog) fail('กู้ด้วยบัญชีนี้ไม่ได้ ใช้ recovery key แทน'); keys=Object.assign({},k,{mins:keys.mins}); let r; try{ r=await rewrap(s,'goog',p,true); }catch(e){ if(e&&e.name==='OperationError') fail('กู้ด้วยบัญชีนี้ไม่ได้ ใช้ recovery key แทน'); throw e; } showRec(r,()=>{ mem.size?done():start(); syncNow(); }); },link('ใช้ recovery key แทน',()=>recover()),link('กลับ',signin));
function start(){
  const file=el('input',{type:'file',accept:'.json,application/json',id:'v-file'}), lab=el('label',{className:'btn file-btn',style:'width:100%;'},t('นำข้อมูลจากไฟล์ backup'),file); file.onchange=()=>{ if(file.files[0]) take(file.files[0]).catch(x=>err(x&&x.say||'ไฟล์นี้ไม่ใช่ backup ของ My Asset')); }; lab.again=()=>{ start(); return lab; };
  const demo=el('button',{type:'button',className:'btn secondary',style:'width:100%;'},t('ลองด้วยข้อมูลสมมติ')); demo.onclick=()=>{ demo.disabled=true; fill(window.myAssetDemo()).catch(x=>{ demo.disabled=false; console.error(x); err('บันทึกไม่สำเร็จ ลองใหม่อีกครั้ง'); }); };
  screen('เริ่มจากอะไร','',[lab,demo,link('เริ่มจากว่างเปล่า',()=>fill({'holdings/cash':{items:[]}}))]);
}
const COLLS=['holdings','misc','cashflow','insurance','history','tax','settings','cash','global','fx'], okDocs=d=>d&&typeof d==='object'&&!Array.isArray(d)&&Object.keys(d).some(p=>p.startsWith('holdings/'))&&Object.keys(d).every(p=>/^[a-z]+\/[\w-]+$/.test(p)&&COLLS.includes(p.split('/')[0])&&isObj(d[p]))&&(typeof window.checkDocs!=='function'||window.checkDocs(d));
const u8=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function take(f){
  let j=null; if(f.size<1e7) try{ j=JSON.parse(await f.text()); }catch(e){} if(!j||j.app!=='myasset'||j.v!==1||!(j.docs||j.enc)) fail('ไฟล์นี้ไม่ใช่ backup ของ My Asset');
  const load=d=>{ delete d['settings/lock']; if(!okDocs(d)) fail('ไฟล์นี้ไม่ใช่ backup ของ My Asset'); return fill(d); }; if(j.docs) return load(j.docs);
  screen('ไฟล์นี้มีรหัสผ่าน','',[field('v-fpw','รหัสผ่านของไฟล์','password','off')],'เปิดไฟล์',async()=>{ let d; try{ d=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:u8(j.enc.iv)},await kek(val('v-fpw'),u8(j.enc.salt),Math.min(5e6,+j.enc.iter||0)),u8(j.data)))); }catch(e){ fail('รหัสผ่านไม่ถูกต้อง หรือไฟล์เสียหาย'); } d=d.docs||d; await load(d); },link('กลับ',start));
}
let bad=0; const slow=()=>new Promise(r=>setTimeout(r,Math.min(8000,bad>3?1000*2**(bad-3):0)));
const signin=()=>screen('เข้าสู่ระบบ',dev.email||'',[field('v-pw','รหัสผ่าน','password','current-password')],'เข้าสู่ระบบ',async()=>{ await slow(); try{ await unlock(val('v-pw')); }catch(e){ if(e&&e.name!=='OperationError') throw e; bad++; fail('รหัสผ่านไม่ถูกต้อง'); } mem.size?done():start(); },link('ลืมรหัสผ่าน',()=>S.configured&&dev.email&&keys.goog?byGoogle():recover()));
const recover=()=>screen('ตั้งรหัสผ่านใหม่','',[field('v-rec','Recovery key','text','off'),...pw2()],'ตั้งรหัสผ่านใหม่',async()=>{ const p=two(); await slow(); let r; try{ r=await rewrap(normRec(val('v-rec')),'rec',p,true); }catch(e){ if(e&&e.name!=='OperationError') throw e; bad++; fail('Recovery key ไม่ถูกต้อง'); } showRec(r,()=>mem.size?done():start()); },link('กลับ',signin),
  link('ลบข้อมูลในเครื่องนี้แล้วเริ่มใหม่',async b=>{ if(!b.dataset.sure){ b.dataset.sure='1'; b.textContent=t('กดอีกครั้งเพื่อลบข้อมูลทั้งหมดในเครื่องนี้'); return; } await tx(['meta','docs','base'],'readwrite',x=>{ x.objectStore('base').clear(); x.objectStore('docs').clear(); x.objectStore('meta').clear(); }); location.reload(); }));
['pointerdown','keydown','scroll','touchstart'].forEach(e=>addEventListener(e,()=>{ last=Date.now(); },{passive:true,capture:true}));
const idle=()=>{ if(dek&&keys.mins>0&&Date.now()-last>keys.mins*60000) host.lock(); }; setInterval(idle,10000); document.addEventListener('visibilitychange',idle);
document.addEventListener('DOMContentLoaded',async()=>{
  box=document.getElementById('lock-screen'); box.hidden=false; document.body.classList.add('locked'); shell(true);
  try{ if(!crypto.subtle) throw new Error('insecure'); idb=await open(); keys=await tx('meta','readonly',x=>x.objectStore('meta').get('keys')); dev=await tx('meta','readonly',x=>x.objectStore('meta').get('dev'))||{}; keys?signin():S.configured?welcome():setup(); }
  catch(e){ console.error(e); box.replaceChildren(el('div',{className:'lock-box'},el('div',{className:'mark'},'฿'),el('p',{className:'scan-warn'},t('เครื่องนี้เก็บข้อมูลแบบเข้ารหัสไม่ได้ ลองเปิดผ่าน https หรือเลิกใช้โหมดส่วนตัว')))); }
});
})();
