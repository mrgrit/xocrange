/* Free content library and read-only commercial scenario catalog. */
'use strict';
window.DataCenterWorkspaces=(()=>{
 let generation=0;
 function catalog(d){
  const items=d.offerings||[],categories=[...new Set(items.map(c=>c.category))];
  return `<section class="academy-library" aria-label="아카데미 콘텐츠 카탈로그"><header class="al-header"><div><span class="cw-eyebrow">6F / ACADEMY CONTENT LIBRARY</span><h2>콘텐츠 카탈로그</h2><p>관심 있는 콘텐츠를 선택하세요.</p></div><div class="al-tools">${Places.buttons(Places.floorItems('6F').filter(i=>i.id!=='academy'))}<a href="#academy/history" class="al-history">내 학습 기록 ↗</a></div></header><div class="al-controls"><label class="al-search"><span>검색</span><input data-al-search type="search" placeholder="콘텐츠 이름으로 검색" aria-label="콘텐츠 검색"></label><select data-al-category aria-label="콘텐츠 분야"><option value="">전체 분야</option>${categories.map(c=>`<option>${esc(c)}</option>`).join('')}</select><button data-al-available aria-pressed="false">이용 가능한 콘텐츠</button><span class="al-count"><b data-al-count>${items.length}</b>개 콘텐츠 · 이용 가능 ${items.filter(c=>c.available).length}</span></div><div class="al-grid">${items.map((c,i)=>{
   const tag=c.available?'a':'article',attrs=c.available?`href="${esc(c.route)}"`:'aria-disabled="true"';
   return `<${tag} ${attrs} class="al-card ${c.available?'is-available':'is-unavailable'}" data-al-title="${esc(c.title.toLowerCase())}" data-al-category-value="${esc(c.category)}" data-al-enabled="${c.available}" data-al-id="${esc(c.id)}"><div class="al-cover al-palette-${categories.indexOf(c.category)%5}"><div class="al-cover-grid"></div><span class="al-mark">${esc(c.mark)}</span><img src="/assets/xoc-range-logo.png" alt="" loading="lazy"><span class="al-category">${esc(c.category)}</span></div><div class="al-copy"><div class="al-card-meta"><span>${c.available?esc(c.source):'ACADEMY'}</span><span class="al-availability">${c.available?'이용 가능':'미설치'}</span></div><h3>${esc(c.title)}</h3><footer>${c.available?'콘텐츠 열기 ↗':'—'}</footer></div></${tag}>`;
  }).join('')}</div><p class="al-empty" hidden>검색 조건에 맞는 콘텐츠가 없습니다.</p></section>`;
 }
 function bindCatalog(host=document){
  const library=host.querySelector('.academy-library');if(!library)return;
  const query=library.querySelector('[data-al-search]'),category=library.querySelector('[data-al-category]'),available=library.querySelector('[data-al-available]');
  const filter=()=>{let count=0;for(const card of library.querySelectorAll('.al-card')){const shown=card.dataset.alTitle.includes(query.value.trim().toLowerCase())&&(!category.value||card.dataset.alCategoryValue===category.value)&&(available.getAttribute('aria-pressed')!=='true'||card.dataset.alEnabled==='true');card.hidden=!shown;if(shown)count++;}library.querySelector('[data-al-count]').textContent=count;library.querySelector('.al-empty').hidden=count!==0;};
  query.oninput=filter;category.onchange=filter;available.onclick=()=>{available.setAttribute('aria-pressed',String(available.getAttribute('aria-pressed')!=='true'));filter();};
 }
 // 4F 운영 사무실(ADR 0021): Community에서는 업무 PC 두 자리만 열린다. 나머지 자리는 Live Fire 이상.
 function office(){return `<div class="commercial-workspace" data-workspace-floor="4F"><div class="cw-heading"><div><span class="cw-eyebrow">4F / OPERATIONS OFFICE · OFFICE DESKS</span><h2>업무용 PC</h2><p>내부 근무자의 PC입니다. 이 PC의 활동은 업무망(10.20.70.0/24)에서 IPS를 거쳐 SIEM에 기록됩니다.</p></div></div><div id="cw-connected-catalog" class="cw-catalog">불러오는 중…</div><p class="cw-muted">직원·운영 리드 PC는 Live Fire 이상에서 사용할 수 있습니다.</p></div>`;}
 async function desks(host,sequence){
  const [floor,state]=await Promise.all([api('datacenter/floors/4F'),desktopState()]);if(sequence!==generation||!host.isConnected)return;
  host.innerHTML=(floor.desks||[]).map(d=>{const up=d.desktop?state[d.desktop]===true:d.state==='running';
   const action=d.desktop?(up?`<button type="button" data-place="desktop-${esc(d.desktop)}" data-act="place.desktop-${esc(d.desktop)}">Windows 화면 열기 ↗</button>`:'<span>설치되지 않음 · Core에서 <code>sudo xoc windows install</code></span>'):(d.terminal?`<button type="button" data-place="terminal-${esc(d.id)}" data-act="place.terminal-${esc(d.id)}">웹 터미널 열기 ${Places.split?'▥':'↗'}</button>`:'<span>웹 터미널 미설치</span>');
   return `<article class="cw-content-card cw-real-card" data-desk="${esc(d.id)}"><div class="cw-card-copy"><span>${esc(d.os)} · ${esc(d.address)}</span><h3>${esc(d.title)}</h3><p>${esc(d.note)}</p><footer><span>${esc(d.host)} · ${up?'켜짐':'꺼짐 또는 미설치'}</span>${action}</footer></div></article>`;}).join('')||'업무망(업무용 PC)을 선택 설치하면 표시됩니다.';
 }
 // 1F 보안 로비: Core 관리 자리 셋(계정·접근 제어, 감사 기록, 라이선스). 관리자에게만 열린다.
 function lobby(){
  const notes={access:['계정 관리','사람과 에이전트 계정, 역할, 접근 권한을 관리합니다.'],audit:['감사 로그','계정·권한·장비 설정의 변경 이력을 조회합니다.'],license:['라이선스','설치 등급, 모듈 권한, 만료일을 확인합니다.']};
  const desks=Places.floorItems('1F').map(i=>{const [kicker,text]=notes[i.id]||['',i.note||''];
   return `<article class="cw-content-card cw-real-card" data-desk="${esc(i.id)}"><div class="cw-card-copy"><span>${esc(kicker)}</span><h3>${esc(i.title)}</h3><p>${esc(text)}</p><footer><span>관리자</span><button type="button" data-place="${esc(i.id)}" data-act="place.${esc(i.id)}">${esc(i.title)} 열기 ${Places.split?'▥':'↗'}</button></footer></div></article>`;}).join('');
  return `<div class="commercial-workspace" data-workspace-floor="1F"><div class="cw-heading"><div><span class="cw-eyebrow">1F / SECURITY LOBBY · ADMIN DESKS</span><h2>보안 로비</h2><p>관리자 전용: 계정·접근 제어, 감사 기록, 라이선스.</p></div></div><div class="cw-catalog">${desks||'관리자 계정으로 로그인해야 사용할 수 있습니다.'}</div></div>`;
 }
 // 8F Agent Office (ADR 0027): an empty desk the licensed module's screen layer fills (agent definitions, skills).
 function agentOffice(){return `<div class="commercial-workspace" data-workspace-floor="8F"><div class="cw-heading"><div><span class="cw-eyebrow">8F / AGENT OFFICE</span><h2>작업 요청 · 에이전트 정의 · skill</h2><p>운영 에이전트에게 작업을 요청하고 결과 보고를 받습니다. 에이전트 정의와 처리 방식(skill)을 추가·수정·삭제합니다. 저장하면 모듈이 버전을 붙여 보관하고 다음 실행부터 씁니다.</p></div></div><div id="agent-office-slot" data-module-slot="agent-office"><p class="cw-note">모듈 화면을 불러오는 중…</p></div></div>`;}
 function render(floor){if(floor==='8F')return agentOffice();if(floor==='1F')return lobby();if(floor==='4F')return office();return `<div class="commercial-workspace ${floor==='6F'?'cw-academy-display':''}" data-workspace-floor="${floor}">${floor==='6F'?'':`<div class="cw-heading"><div><span class="cw-eyebrow">LIVE FIRE / CYBER COMBAT RANGE</span><h2>공방전 시나리오</h2><p>Red 공격 · Blue 대응 · Purple 분석과 보고</p></div></div>`}<div id="cw-connected-catalog" class="${floor==='6F'?'cw-library-host':'cw-catalog'}">콘텐츠를 불러오는 중…</div></div>`;}
 async function hydrate(floor){if(floor==='8F'){window.dispatchEvent(new CustomEvent('xoc:module-slot',{detail:{slot:'agent-office'}}));return;}
  const sequence=++generation,host=document.getElementById('cw-connected-catalog');if(!host)return;
  if(floor==='1F')return;if(floor==='4F')return desks(host,sequence);
  if(!session.navigation?.some(n=>n.id==='academy')){host.textContent='아카데미 모듈을 선택 설치하면 콘텐츠를 볼 수 있습니다.';return;}
  const d=await api('academy');if(sequence!==generation||!host.isConnected)return;
  if(floor==='6F'){host.innerHTML=catalog(d);bindCatalog(host);}
  else host.innerHTML=d.scenarios.map(s=>`<a class="cw-content-card cw-real-card" href="#academy/scenario/${s.id}"><div class="cw-card-copy"><span>${s.category==='xoc-web-defense'?'웹 침해 대응':'리눅스·네트워크 침해 대응'}</span><h3>${esc(s.title)}</h3><p>Red 35 · Blue 45 · Purple 20</p><footer><span>${s.missions}개 미션 · ${s.total_points}점</span><strong>미션 보기 ↗</strong></footer></div></a>`).join('');
 }
 async function snapshot(){return api('academy');}
 return {render,hydrate,snapshot,catalog,bindCatalog};
})();
