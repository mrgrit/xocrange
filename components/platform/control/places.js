/* 기능 위치(ADR 0022): 첫 화면(데이터센터)에서 모든 기능으로 가는 길과, 연 화면을 어디에 보이는가.
   - 층마다 그 층의 기능을 둔다. 첫 화면에는 목록을 두지 않는다: 층을 눌러 들어가 그 층에서 찾는다. 실습 도구(네트워크 시뮬레이터, 클라우드 실습)는 이 데이터센터의 설비가 아니라서 6F 아카데미에 둔다.
   - 사람이 쓰는 판(Community, Live Fire): 첫 화면에서 연 기능은 새 창으로 열고 첫 화면은 그대로 남는다.
   - Joint Force: 작업 공간을 칸으로 나눈다(첫 화면 + 최대 3칸). 칸 안의 화면은 같은 출처의 틀이다.
   - 작업 칸(ADR 0022 개정 2026-12-17): 첫 화면 전체를 담는 칸. 칸 안에서 연 기능은 옆 칸이 아니라 그 칸 안에서 열린다.
     한 칸을 한 작업자가 쓴다(Joint Force는 에이전트마다 한 칸). */
'use strict';
window.Places=(()=>{
 const inPane=window.top!==window.self;   // a Core screen inside a pane of the same Core (the front answers 400 to a query on /core/)
 if(inPane)document.documentElement.classList.add('in-pane');
 const own=inPane&&(()=>{try{return !!(window.frameElement&&window.frameElement.hasAttribute('data-in-place'));}catch{return false;}})();   // a work pane
 const MAX=3;let panes=[];
 const S=()=>(typeof session==='object'&&session)||{};   // app.js's session (a global binding, not a window property)
 const nav=id=>(S().navigation||[]).find(p=>p.id===id);
 const deviceNames={fw:'방화벽',ips:'침입 방지',waf:'웹 방화벽'};
 const terminalNames={attacker:'공격 실습 단말','office-pc':'업무용 PC',host:'Core 장비'};
 function terminals(){return (S().terminal||[]).concat(S().terminal_host?['host']:[]);}
 // Every function an entry: id, title, where it lives, and what opens. `act` is the stable control name.
 function catalog(){
  const s=S(),admin=s.role==='admin',floors=[];
  const add=(floor,title,items)=>{items=items.filter(Boolean);if(items.length)floors.push({floor,title,items});};
  const core=(id,title,hash,note)=>({id,title,hash,note,kind:'core'});
  add('1F','보안 로비',admin?[core('access','계정·접근 제어','access','사람과 에이전트 계정, 역할'),core('audit','감사 기록','audit','계정·권한·장비 설정 변경 이력'),core('license','라이선스','license','등급과 모듈 권한')]:[]);
  add('2F','일반 전산실',[
   ...(s.consoles||[]).map(c=>core('console-'+c,deviceNames[c]||c,c+'/policies','정책 보기·추가·적용')),
   s.siem_search&&core('siem-search','SIEM 검색','siem','저장된 보안 이벤트 검색'),
   s.siem_available&&{id:'siem',title:'SIEM 대시보드',href:'/siem/',note:'경보·이벤트 분석(별도 로그인)',kind:'siem'},
   nav('noc')&&core('noc','보안 경로 관제','noc','진입 → 방화벽 → IPS → WAF'),
   nav('portal')&&core('portal','서비스 현황','portal','설치된 서비스와 상태'),
   core('lab','실습 환경','lab','실습 대상 주소와 공격 단말'),
   ...terminals().filter(t=>t!=='office-pc').map(t=>({id:'terminal-'+t,title:'웹 터미널 · '+terminalNames[t],href:'/terminal/#'+t,note:t==='host'?'Core가 설치된 서버(관리자)':'외부망 공격 실습',kind:'terminal',target:t}))]);
  add('4F','운영 사무실',[
   terminals().includes('office-pc')&&{id:'terminal-office-pc',title:'웹 터미널 · 업무용 PC',href:'/terminal/#office-pc',note:'업무망 리눅스 PC',kind:'terminal',target:'office-pc'},
   ...(s.desktops||[]).map(d=>({id:'desktop-'+d,title:'Windows 화면',note:'업무망 Windows 실습 PC',kind:'desktop',target:d}))]);
  // XOC 관제센터 (Joint Force): the operations wall screens. The same functions stay reachable from 1F and 2F.
  const jf=(s.edition||{}).tier==='joint-force'&&(s.edition||{}).state==='active';
  add('XOC','xOC 관제센터',jf&&admin?[
   nav('noc')&&core('noc','보안 경로 관제','noc','진입 → 방화벽 → IPS → WAF'),
   s.siem_search&&core('siem-search','SIEM 검색','siem','저장된 보안 이벤트 검색'),
   s.siem_available&&{id:'siem',title:'SIEM 대시보드',href:'/siem/',note:'경보·이벤트 분석(별도 로그인)',kind:'siem'},
   core('audit','감사 기록','audit','사람과 에이전트의 변경 기록'),
   core('access','계정·접근 제어','access','에이전트 계정과 역할')]:[]);
  add('6F','아카데미',[
   nav('academy')&&core('academy','아카데미','academy','강좌·미션·실습 기록'),
   s.netsim&&{id:'netsim',title:'네트워크 시뮬레이터',href:'/core/netsim/',hash:'netsim',note:'라우터·스위치 실습 · Core에 랩 저장',kind:'netsim'},
   s.cloud&&core('cloud','클라우드 실습','cloud','실습 클라우드 콘솔·계정·리소스')]);
  add('B1','전력 · 냉각 설비',(s.navigation||[]).filter(p=>p.route.startsWith('/core/#module/')).map(p=>core('module-'+p.component_id,p.title,p.route.slice(7),'설치된 모듈')));
  return floors;
 }
 function find(id){for(const f of catalog())for(const i of f.items)if(i.id===id)return i;return null;}
 // What a device in the 2F racks opens.
 function forAsset(a){
  const ids={fw:['console-fw'],ips:['console-ips'],web:['console-waf'],siem:['siem-search','siem'],indexer:['siem-search','siem'],dashboard:['siem'],platform:['portal','terminal-host'],attacker:['terminal-attacker','lab'],'office-pc':['terminal-office-pc']}[a.service]||(a.kind==='target'?['lab']:[]);
  return ids.map(find).filter(Boolean);
 }
 function split(){const e=S().edition||{};return e.tier==='joint-force'&&e.state==='active';}
 function address(p){return p.kind==='core'?'/core/'+(p.hash?'#'+p.hash:''):p.href;}
 function titleFor(hash){const head=String(hash||'').split('/')[0];return (typeof labels==='object'&&labels[head])||hash;}
 function open(place){
  if(typeof place==='string')place=find(place)||{id:place,title:titleFor(place),hash:place,kind:'core'};
  if(!place)return;
  if(own&&place.kind!=='desktop'){location.href=address(place);return;}   // a work pane keeps what it opens
  if(inPane&&window.parent!==window){try{if(window.parent.Places){window.parent.Places.open(place);return;}}catch{}}
  if(place.kind==='desktop'){if(typeof openDesktop==='function')act(()=>openDesktop(place.target));return;}   // needs a ticket and a full window
  if(!split()){const w=window.open(address(place),'xoc-'+place.id);if(w)w.opener=null;return;}
  pane(place);
 }
 // ---- split workspace (Joint Force) ----
 function grid(){
  let g=document.getElementById('pane-grid');if(g)return g;
  const content=document.querySelector('.workspace-main > .content');if(!content)return null;
  g=document.createElement('div');g.id='pane-grid';g.className='pane-grid';content.before(g);
  const first=document.createElement('section');first.className='pane pane-main';first.dataset.pane='main';g.append(first);first.append(content);
  return g;
 }
 function layout(){const g=grid();if(!g)return;g.dataset.n=String(panes.length+1);document.body.classList.toggle('ws-split',panes.length>0);}
 function pane(place){
  const g=grid();if(!g){const w=window.open(address(place),'xoc-'+place.id);if(w)w.opener=null;return;}
  const open=panes.find(p=>p.id===place.id);
  if(open){open.node.classList.remove('pane-flash');void open.node.offsetWidth;open.node.classList.add('pane-flash');return;}
  if(panes.length>=MAX)close(oldest());
  const node=document.createElement('section');node.className='pane';node.dataset.pane=place.id;
  const src=address(place);
  node.innerHTML=`<header class="pane-bar"><strong>${esc(place.title)}</strong><span class="pane-actions"><button type="button" class="quiet" data-pane-window="${esc(place.id)}" data-act="pane.window.${esc(place.id)}">새 창</button><button type="button" class="quiet" data-pane-close="${esc(place.id)}" data-act="pane.close.${esc(place.id)}" aria-label="${esc(place.title)} 칸 닫기">닫기 ×</button></span></header><iframe title="${esc(place.title)}" src="${esc(src)}"></iframe>`;
  g.append(node);panes.push({id:place.id,place,node});layout();
 }
 // A full pane gives way: the oldest screen pane first, a work pane only when all are work panes.
 function oldest(){return (panes.find(p=>!p.work)||panes[0]).id;}
 // A work pane: the whole first screen in one pane. Called again with the same key, it renames the pane and keeps it.
 function work(key,title){
  const id='work-'+String(key).replace(/[^a-z0-9-]/gi,'-'),g=grid();if(!g)return null;
  const had=panes.find(p=>p.id===id);
  if(had){had.node.querySelector('.pane-bar strong').textContent=title;had.node.querySelector('iframe').title=title;return had.node;}
  if(panes.length>=MAX)close(oldest());
  const node=document.createElement('section');node.className='pane pane-work';node.dataset.pane=id;
  node.innerHTML=`<header class="pane-bar"><strong>${esc(title)}</strong><span class="pane-actions"><button type="button" class="quiet" data-pane-close="${esc(id)}" data-act="pane.close.${esc(id)}" aria-label="${esc(title)} 칸 닫기">닫기 ×</button></span></header><iframe title="${esc(title)}" src="/core/#datacenter" data-in-place=""></iframe>`;
  g.append(node);panes.push({id,place:{id,title,hash:'datacenter',kind:'core'},node,work:true});layout();
  return node;
 }
 function close(id){const i=panes.findIndex(p=>p.id===id);if(i<0)return;panes[i].node.remove();panes.splice(i,1);layout();}
 document.addEventListener('click',e=>{
  const p=e.target.closest('[data-place]');if(p){e.preventDefault();e.stopPropagation();open(p.dataset.place);return;}
  const c=e.target.closest('[data-pane-close]');if(c){close(c.dataset.paneClose);return;}
  const w=e.target.closest('[data-pane-window]');if(w){const x=panes.find(q=>q.id===w.dataset.paneWindow);if(x){const win=window.open(address(x.place),'xoc-'+x.id);if(win)win.opener=null;close(x.id);}return;}
  // A link inside the first screen opens its screen beside it (new window or pane); the first screen stays.
  const link=e.target.closest('#dc-stage a[href^="#"]');if(link&&!e.defaultPrevented){const hash=link.getAttribute('href').slice(1);if(hash&&hash!=='datacenter'){e.preventDefault();e.stopPropagation();open({id:'route-'+hash.replace(/[^a-z0-9-]/gi,'-'),title:(link.textContent||'').trim().replace(/\s*[›↗→]\s*$/,'')||titleFor(hash),hash,kind:'core'});}}
 },true);
 // What a floor holds. The first screen shows no list: one picks a floor, then finds the function inside it
 // (owner 2026-12-15: the agent clicks a floor and finds the menu there). A floor's label says what is inside.
 function floorItems(floor){return (catalog().find(f=>f.floor===floor)||{items:[]}).items;}
 const hints={'1F':'계정 · 감사 기록 · 라이선스','2F':'보안 장비 · SIEM · 관제','4F':'업무용 PC','6F':'강좌 · 실습 도구','XOC':'보안 경로 관제 · SIEM 검색 · 에이전트 기록','8F':'에이전트 정의 · skill'};
 function floorHint(floor){if(floor==='8F')return S().agent_office?hints['8F']:'';const items=floorItems(floor);if(!items.length)return '';return floor==='B1'?items.map(i=>i.title).join(' · '):hints[floor]||'';}
 function buttons(items){return items.map(i=>`<button type="button" class="workspace-link dc-console-link" data-place="${esc(i.id)}" data-act="place.${esc(i.id)}">${esc(i.title)} 열기 ${split()?'▥':'↗'}</button>`).join('');}
 return {catalog,find,forAsset,open,close,work,floorItems,floorHint,buttons,get split(){return split();},inPane,own};
})();
