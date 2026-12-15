/* 보안 경로 관제(ADR 0024): 요청이 지나가는 길을 무대처럼 보여 준다.
   외부망의 출발점 → 진입점 → 방화벽 → 침입 방지 → 웹 방화벽 → 내부망 실습 대상을 한 줄의 선으로 잇고,
   장비 기록에 새 줄이 생기면 그 판정대로 점이 선을 따라 움직인다(통과는 지나가고, 차단은 그 장비에서 터진다).
   정책 판이 바뀌면 그 장비가 보라색으로 빛나고, 오른쪽 "지금 일어나는 일"에 누가 무엇을 했는지 쌓인다. */
'use strict';
window.NocStage=(()=>{
 const e=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const PATH=[['ingress',null,'진입점','HTTPS 요청을 받아 검사 구간으로 넘깁니다'],['fw','fw','방화벽','주소·포트로 허용과 차단'],['ips','ips','침입 방지','패킷 내용의 공격 서명'],['web','waf','웹 방화벽','웹 요청의 공격 패턴']];
 const ZONE={ext:'외부망',user:'사용자망',pipe:'중계망',dmz:'DMZ',int:'내부망',office:'업무망'};
 const reduce=matchMedia('(prefers-reduced-motion: reduce)').matches;
 let state=null,timer=0,healthAt=0,listener=null,drawn={packets:0,ticks:0,feed:0};
 const running=a=>a.health?.state==='running';
 function node(a,cls,extra=''){return `<div class="${cls} ${running(a)?'':'down'}" data-asset="${e(a.asset_id)}"><span class="ops-dot"></span><span class="ops-node-name">${e(a.title)}</span><small>${a.zones.map(z=>ZONE[z]||z).join(' · ')}</small>${extra}</div>`;}
 function render(d){
  const by=s=>d.assets.find(a=>a.service===s);
  const stages=PATH.map(([svc,dev,title,role])=>({svc,dev,title,role,a:by(svc)})).filter(x=>x.a);
  const sources=d.assets.filter(a=>a.kind==='client'&&a.zones.includes('ext'));
  const targets=d.assets.filter(a=>a.kind==='target');
  const used=new Set([...stages.map(s=>s.a),...sources,...targets]);
  const support=d.assets.filter(a=>!used.has(a));
  const up=d.assets.filter(running).length;
  const cp=s=>`<div class="ops-cp ${running(s.a)?'':'down'}" data-asset="${e(s.a.asset_id)}" data-cp="${s.dev||s.svc}">
   ${s.dev?`<button class="ops-cp-open" data-place="console-${s.dev}" data-act="noc.open.${s.dev}" aria-label="${e(s.title)} 정책 화면 열기"></button>`:''}
   <span class="ops-cp-head"><span class="ops-dot"></span><strong>${e(s.title)}</strong>${s.dev?`<span class="ops-rev" data-rev="${s.dev}">정책 —</span>`:''}</span>
   <span class="ops-cp-role">${e(s.role)}</span>
   ${s.dev?`<span class="ops-counts" data-counts="${s.dev}"><span class="pass"><b>0</b>통과</span><span class="block"><b>0</b>차단</span><span class="detect"><b>0</b>탐지</span></span><span class="ops-last" data-last="${s.dev}">기록을 읽는 중</span>`:'<span class="ops-counts quiet"><span>요청을 받아 넘김</span></span>'}
  </div>`;
  return `<section class="ops-stage" id="noc-stage">
   <header class="ops-head"><div><p>밖에서 온 요청은 진입점, 방화벽, 침입 방지, 웹 방화벽을 차례로 지나 실습 대상에 닿습니다. 장비가 기록을 남기면 점이 그 길을 따라 움직입니다.</p></div>
    <div class="ops-health ${up===d.assets.length?'':'warn'}"><b>${up}</b><span>/ ${d.assets.length} 실행 중</span></div></header>
   <div class="ops-body">
    <div class="ops-map" id="ops-map">
     <div class="ops-zone z-ext"><span>외부망</span></div><div class="ops-zone z-path"><span>검사 구간</span></div><div class="ops-zone z-int"><span>내부망</span></div>
     <div class="ops-sources">${sources.map(a=>node(a,'ops-node src')).join('')||'<div class="ops-node src"><span class="ops-node-name">외부 사용자</span></div>'}</div>
     <div class="ops-path"><div class="ops-wire" aria-hidden="true"></div>${stages.map(cp).join('')}</div>
     <div class="ops-targets">${targets.map(a=>node(a,'ops-node dst')).join('')}</div>
     <div class="ops-packets" aria-hidden="true"></div>
    </div>
    <aside class="ops-feed"><h3>지금 일어나는 일</h3><ol id="ops-feed"><li class="ops-feed-empty">장비 기록과 작업 기록을 기다리는 중</li></ol></aside>
   </div>
   <footer class="ops-support"><span class="ops-support-title">함께 도는 서비스</span>${support.map(a=>`<span class="ops-pill ${running(a)?'':'down'}" data-asset="${e(a.asset_id)}"><span class="ops-dot"></span>${e(a.title)}</span>`).join('')}<a class="workspace-link" href="#portal" data-act="noc.go.portal">서비스 현황 전체</a></footer>
  </section>`;
 }
 // Feed: newest first, at most 40.
 function feed(items){
  const list=document.getElementById('ops-feed');if(!list||!items.length)return;
  list.querySelector('.ops-feed-empty')?.remove();
  for(const it of items.slice().reverse()){
   const li=document.createElement('li');li.className='ops-feed-item '+it.tone+(it.fresh?' fresh':'');
   li.innerHTML=`<span class="ops-feed-mark"></span><div><p>${it.who?`<b>${e(it.who)}</b> `:''}${e(it.text)}</p><small>${e(it.where||'')}${it.where?' · ':''}${Live.ago(it.at)}</small></div>`;
   list.prepend(li);
  }
  while(list.children.length>40)list.lastChild.remove();
 }
 function center(el,box){const r=el.getBoundingClientRect();return {x:r.left+r.width/2-box.left,y:r.top+r.height/2-box.top};}
 // One dot along the wire: from the sources to the device that logged it; a block bursts there.
 function packet(dev,verdict,delay){
  const map=document.getElementById('ops-map'),layer=map?.querySelector('.ops-packets'),cp=map?.querySelector(`[data-cp="${dev}"]`);if(!layer||!cp)return;
  const box=map.getBoundingClientRect(),wire=map.querySelector('.ops-wire').getBoundingClientRect(),y=wire.top+wire.height/2-box.top;
  const start=map.querySelector('.ops-path').getBoundingClientRect().left-box.left,at=center(cp,box).x;
  const end=verdict==='block'?at:Math.min(box.width-20,at+(map.querySelector('.ops-targets').getBoundingClientRect().left-box.left-at)*(verdict==='pass'?.55:1));
  const flash=()=>{cp.classList.remove('hit-pass','hit-block','hit-detect');void cp.offsetWidth;cp.classList.add('hit-'+verdict);};
  drawn.packets++;
  if(reduce){setTimeout(flash,delay);return;}
  const dot=document.createElement('span');dot.className='ops-packet '+verdict;dot.style.top=y+'px';layer.append(dot);
  const ms=Math.max(700,(end-start)*2.2),f=verdict==='block'?1:Math.min(.92,Math.max(.15,(at-start)/((end-start)||1)));
  const frames=verdict==='block'?[{transform:`translate(${start}px,-50%)`,opacity:0},{transform:`translate(${at}px,-50%)`,opacity:1}]:[{transform:`translate(${start}px,-50%)`,opacity:0},{transform:`translate(${at}px,-50%)`,opacity:1,offset:f},{transform:`translate(${end}px,-50%)`,opacity:0}];
  const anim=dot.animate(frames,{duration:ms,delay,easing:'cubic-bezier(.4,.1,.3,1)',fill:'forwards'});
  setTimeout(flash,delay+ms*f);
  anim.onfinish=()=>{if(verdict==='block'){dot.classList.add('burst');setTimeout(()=>dot.remove(),700);}else dot.remove();};
 }
 function counts(dev,list){
  const c={pass:0,block:0,detect:0};for(const s of list)c[s.verdict]++;
  const n=document.querySelector(`[data-counts="${dev}"]`);if(n){for(const k of Object.keys(c)){const b=n.querySelector('.'+k+' b');if(b&&b.textContent!==String(c[k])){b.textContent=c[k];b.parentElement.classList.remove('bump');void b.offsetWidth;b.parentElement.classList.add('bump');}}}
  const last=document.querySelector(`[data-last="${dev}"]`);if(last){const s=list.find(x=>x.verdict!=='pass')||list[0];last.textContent=s?`${s.verdict==='pass'?'통과':s.verdict==='block'?'차단':'탐지'} · ${s.why||s.flow}`:'기록 없음';last.className='ops-last '+(s?.verdict||'');}
 }
 async function tick(){
  clearTimeout(timer);
  const stage=document.getElementById('noc-stage');
  if(!stage||view!=='noc'){stop();return;}
  if(!document.hidden){
   const devices=(session.consoles||[]).filter(d=>stage.querySelector(`[data-cp="${d}"]`));
   const results=await Promise.allSettled(devices.map(d=>api('console/'+d)));
   if(!document.getElementById('noc-stage'))return;
   const fresh=[];let delay=0;
   results.forEach((r,i)=>{
    if(r.status!=='fulfilled')return;const dev=devices[i],d=r.value,list=Live.signals(dev,d.events),seen=state.seen[dev]||(state.seen[dev]=new Set());
    const added=state.first?[]:list.filter(s=>!seen.has(Live.key(s)));list.forEach(s=>seen.add(Live.key(s)));
    counts(dev,list);
    const rev=document.querySelector(`[data-rev="${dev}"]`);if(rev)rev.textContent='정책 r'+d.version;
    const was=state.version[dev];state.version[dev]=d.version;
    if(was!==undefined&&was!==d.version){const cp=stage.querySelector(`[data-cp="${dev}"]`);cp?.classList.remove('changed');void cp?.offsetWidth;cp?.classList.add('changed');const h=(d.history||[])[0];
     fresh.push({tone:'change',who:h?.actor,text:`${Live.DEVICE[dev]} 정책 r${was} → r${d.version} 적용`,where:'정책 변경',at:h?.at||new Date().toISOString(),fresh:true});}
    for(const s of added.slice(0,12).reverse()){packet(dev,s.verdict,delay);delay+=Math.min(420,3200/Math.max(1,added.length));}
    for(const s of added.filter(s=>s.verdict!=='pass').slice(0,6))fresh.push({tone:s.verdict,text:`${s.verdict==='block'?'차단':'탐지'} · ${s.why}`,where:`${Live.DEVICE[dev]} · ${s.flow}`,at:s.at,fresh:true});
    if(state.first)for(const s of list.filter(s=>s.verdict!=='pass').slice(0,4))fresh.push({tone:s.verdict,text:`${s.verdict==='block'?'차단':'탐지'} · ${s.why}`,where:`${Live.DEVICE[dev]} · ${s.flow}`,at:s.at});
   });
   if(state.first){const recent=(Live.recent()||[]).slice(0,6).map(a=>({tone:a.tone,who:a.actor,text:a.text,where:'작업 기록',at:a.at}));fresh.push(...recent);fresh.sort((a,b)=>new Date(a.at)-new Date(b.at));}
   feed(fresh);drawn.feed+=fresh.length;drawn.ticks++;state.first=false;
   if(Date.now()-healthAt>15000){healthAt=Date.now();try{const d=await api('noc');health(d);}catch{}}
  }
  timer=setTimeout(tick,4000);
 }
 function health(d){
  for(const a of d.assets){for(const n of document.querySelectorAll(`#noc-stage [data-asset="${a.asset_id}"]`))n.classList.toggle('down',!running(a));}
  const up=d.assets.filter(running).length,h=document.querySelector('#noc-stage .ops-health');if(h){h.classList.toggle('warn',up!==d.assets.length);h.innerHTML=`<b>${up}</b><span>/ ${d.assets.length} 실행 중</span>`;}
 }
 function stop(){clearTimeout(timer);if(listener){Live.off(listener);listener=null;}}
 function mount(){
  stop();state={seen:{},version:{},first:true};healthAt=Date.now();
  listener=items=>feed(items.map(a=>({tone:a.tone,who:a.actor,text:a.text,where:'작업 기록',at:a.at,fresh:true})));Live.on(listener);
  tick();
 }
 // What was drawn, for screen tests: every dot comes from a device log line (JF-DEV-PLAN 7: nothing drawn that is not in a record).
 return {render,mount,stop,stats:()=>({...drawn})};
})();
