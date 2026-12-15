/* 조작 이름(ADR 0023): 화면의 모든 조작 요소에 고정 이름 `data-act`를 붙인다.
   사람에게는 보이지 않는다. 화면을 대신 조작하는 도구(시험 스크립트, 화면 안내, 에이전트 모듈)가
   글자나 위치가 아니라 이 이름으로 요소를 찾는다. 이름은 이미 있는 고정 속성에서 정해지므로
   글자가 바뀌어도 그대로다.

   규칙(위에서 먼저 맞는 것):
   1. 템플릿에 적은 data-act                       그대로
   2. data-nav="x"                                  nav.x
   3. data-dc-floor/enter/rack/asset/mode/...="x"   dc.floor.x, dc.rack.x, dc.asset.x ...
   4. data-tab="x"                                  <화면>.tab.x
   5. data-action="x" (+ data-id="n")               <범위>.x(.n)
   6. id="x"                                        <범위>.x
   7. name="x" (입력 칸)                            <범위>.field.x
   8. 그 밖의 data-키="값" (data-asset 등)           <범위>.키.값
   9. href="#a/b", "/core/#a/b"                     <범위>.go.a.b,  다른 주소 "/siem/"  <범위>.link.siem
   범위: 대화창 안이면 그 대화창 id, 화면 본문(#system-view, #device-view) 안이면 지금 화면, 나머지는 ui.
   어느 규칙에도 맞지 않으면 data-act-missing이 붙는다(시험이 0개인지 센다). */
'use strict';
window.Acts=(()=>{
 const SEL='button,a[href],input:not([type=hidden]),select,textarea,summary,[role=button],[role=tab],[data-action],[data-place]';
 const DC=['floor','enter','rack','asset','mode','zoom','back','facility','facility-pick','facility-back','facility-close','design','learning-route'];
 // Hard to reverse: an agent asks a person first (Joint Force ADR 0005). Everything else it may click by itself.
 const IRREVERSIBLE=/(^|\.)(delete|revoke|rollback)(\.|$)|^review\.apply$|^access\.permission\.|^password-form\.|^ui\.logout$/;
 // Values keep their case so a name matches its address (dc.floor.2F ↔ #datacenter/2F).
 const clean=v=>String(v).trim().replace(/[^A-Za-z0-9가-힣_-]+/g,'-').replace(/^-+|-+$/g,'').slice(0,64);
 const kebab=k=>k.replace(/[A-Z]/g,c=>'-'+c.toLowerCase());
 const SKIP=new Set(['act','actAuto','actMissing','id']);
 const screen=()=>{const v=(typeof view==='string'&&view)||location.hash.slice(1).split('/')[0]||'core';return clean(v)||'core';};
 function scope(el){
  const d=el.closest('dialog[id]');if(d)return clean(d.id);
  if(el.closest('#system-view,#device-view,#device-switch,#tabs,#device-summary,#device-content'))return screen();
  return 'ui';
 }
 function derive(el){
  const a=el.dataset;
  if(a.nav)return 'nav.'+clean(a.nav);
  for(const k of DC){const key='dc'+k.replace(/(^|-)([a-z])/g,(m,p,c)=>c.toUpperCase());if(key in a)return 'dc.'+k+(a[key]?'.'+clean(a[key]):'');}
  for(const key of Object.keys(a))if(/^dc[A-Z]/.test(key))return 'dc.'+kebab(key.slice(2)).replace(/^-/,'')+(a[key]?'.'+clean(a[key]):'');
  if(a.tab)return screen()+'.tab.'+clean(a.tab);
  if(a.action)return scope(el)+'.'+clean(a.action)+(a.id?'.'+clean(a.id):'');
  if(el.id)return scope(el)+'.'+clean(el.id);
  if(el.name&&/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)){const f=el.form?.id;return (f?clean(f):scope(el))+'.field.'+clean(el.name);}
  for(const key of Object.keys(a))if(!SKIP.has(key))return scope(el)+'.'+kebab(key)+(a[key]?'.'+clean(a[key]):'');
  const h=el.getAttribute('href')||'',m=h.match(/^(?:\/core\/)?#(.+)$/);
  if(m)return scope(el)+'.go.'+m[1].split('/').map(clean).filter(Boolean).join('.');
  if(h.startsWith('/'))return scope(el)+'.link.'+h.split(/[?#]/)[0].split('/').map(clean).filter(Boolean).join('.');
  try{const u=new URL(h);if(/^https?:$/.test(u.protocol))return scope(el)+'.link.'+clean(u.hostname)+u.pathname.split('/').map(clean).filter(Boolean).map(x=>'.'+x).join('');}catch{}
  return '';
 }
 function name(root=document){
  const list=root.querySelectorAll?[...(root.matches?.(SEL)?[root]:[]),...root.querySelectorAll(SEL)]:[];
  for(const el of list){
   if(el.dataset.act&&!el.hasAttribute('data-act-auto'))continue;
   const n=derive(el);
   if(n){el.dataset.act=n;el.setAttribute('data-act-auto','');el.removeAttribute('data-act-missing');}
   else{if(el.hasAttribute('data-act-auto')){delete el.dataset.act;el.removeAttribute('data-act-auto');}el.setAttribute('data-act-missing','');}
  }
 }
 let queued=false;
 function queue(){if(queued)return;queued=true;queueMicrotask(()=>{queued=false;name();});}
 function start(){name();new MutationObserver(queue).observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['id','name','href','data-action','data-id','data-tab','data-nav']});}
 const visible=el=>el.getClientRects().length>0&&getComputedStyle(el).visibility!=='hidden';
 function label(el){return (el.getAttribute('aria-label')||el.title||el.innerText||el.value||el.placeholder||'').replace(/\s+/g,' ').trim().slice(0,80);}
 // What can be done on this screen now: the contract a screen-operating tool reads before it clicks.
 function list(){
  name();
  return [...document.querySelectorAll('[data-act]')].filter(visible).map(el=>({act:el.dataset.act,label:label(el),kind:el.tagName.toLowerCase()==='a'?'link':/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)?'field':'button',disabled:Boolean(el.disabled||el.getAttribute('aria-disabled')==='true'),reversible:!IRREVERSIBLE.test(el.dataset.act)}));
 }
 function missing(){name();return [...document.querySelectorAll('[data-act-missing]')].filter(visible).map(el=>el.outerHTML.slice(0,160));}
 function find(act){return [...document.querySelectorAll('[data-act]')].find(el=>el.dataset.act===act&&visible(el))||null;}
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start);else start();
 return {name,list,missing,find,address:()=>location.hash.slice(1),reversible:act=>!IRREVERSIBLE.test(act)};
})();
