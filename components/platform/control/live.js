/* 최근 이벤트 표시줄(ADR 0024): 누가 무엇을 했는지와 장비가 무엇을 막았는지를 화면이 바로 보여 준다.
   - 감사 기록을 몇 초마다 읽어 모든 화면 윗줄 아래에 가장 최근 일을 한 줄로 띄운다(새 일이면 빛난다).
   - 방화벽·IPS·웹 방화벽 기록 원문을 판정(허용·차단·탐지) 줄로 읽는다. 관제 화면과 장비 화면이 같이 쓴다.
   Core 안에 에이전트는 없다. 에이전트가 Core API로 한 일도 사람이 한 일처럼 감사 기록에 남고, 여기는 그것을 읽기만 한다. */
'use strict';
window.Live=(()=>{
 const S=()=>(typeof session==='object'&&session)||{};
 const e=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const DEVICE={fw:'방화벽',ips:'침입 방지',waf:'웹 방화벽',web:'웹 방화벽'};
 const TERMINAL={attacker:'공격 실습 단말','office-pc':'업무용 PC',host:'Core 장비'};
 // One audit record → a plain sentence, and its signal colour.
 function describe(a){
  const t=a.target||'',dev=DEVICE[t]||t,ver=a.before?.version,after=a.after?.version;
  const out=a.outcome,denied=['denied','rejected'].includes(out);
  const map={
   login:()=>out==='allowed'?'로그인':'로그인 실패',logout:()=>'로그아웃',password:()=>'비밀번호 변경',
   user:()=>`계정 ${t} ${a.after?.active===false?'비활성화':'저장'}`,
   device_policy:()=>`${dev} 쓰기 ${a.after?.write_enabled?'허용':'잠금'}`,
   console_preview:()=>`${dev} 정책 변경 검토${ver!=null?' (r'+ver+')':''}`,
   console_apply:()=>out==='applied'?`${dev} 정책 적용 r${ver} → r${ver+1}`:`${dev} 정책 적용 ${denied?'거부':'요청'}`,
   terminal_open:()=>`웹 터미널 열기 · ${TERMINAL[t]||t}`,terminal_records:()=>`명령 기록 보기 · ${TERMINAL[t]||t}`,console_open:()=>`Windows 화면 열기 · ${t}`,
   access:()=>'로그인 없는 요청 차단',authorization:()=>'권한 없는 요청 차단',csrf:()=>'출처 확인 실패 요청 차단',note_assist:()=>'실습 노트 정리 요청',
   agent_office_put:()=>`에이전트 정의 저장 요청 · ${t}`,agent_office_delete:()=>`에이전트 정의 삭제 요청 · ${t}`};
  const text=(map[a.action]||(()=>a.action.startsWith('facility_')?'설비 조치 · '+a.action.slice(9):a.action))();
  const tone=denied?'block':['applied','changed'].includes(out)||a.action==='console_apply'&&out==='applied'?'change':'ok';
  return {actor:a.actor,text,tone,at:a.at,id:a.id};
 }
 function ago(at){const s=Math.max(0,Math.round((Date.now()-new Date(at))/1000));return s<5?'방금':s<60?s+'초 전':s<3600?Math.floor(s/60)+'분 전':new Date(at).toLocaleString('ko-KR',{hour12:false,month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit'});}
 // Device log lines → {at, verdict: pass|block|detect, flow, why}
 const MONTH={Jan:0,Feb:1,Mar:2,Apr:3,May:4,Jun:5,Jul:6,Aug:7,Sep:8,Oct:9,Nov:10,Dec:11};
 function signal(device,line){
  if(device==='fw'){const m=/^(\S+)\s.*?\[xoc-fw\]\s+(ACCEPT|DROP|REJECT)\b(.*)$/.exec(line);if(!m)return null;const f=k=>(new RegExp('\\b'+k+'=(\\S+)').exec(m[3])||[])[1]||'';
   return {at:m[1],verdict:m[2]==='ACCEPT'?'pass':'block',flow:`${f('SRC')} → ${f('DST')}${f('DPT')?':'+f('DPT'):''}`,why:(f('PROTO')||'')+(m[2]==='ACCEPT'?' 허용 규칙 일치':' 차단 규칙 일치'),raw:line};}
  if(device==='ips'){let j;try{j=JSON.parse(line);}catch{return null;}if(j.event_type!=='alert'||!j.alert)return null;
   return {at:j.timestamp,verdict:j.alert.action==='blocked'?'block':'detect',flow:`${j.src_ip} → ${j.dest_ip}:${j.dest_port}`,why:j.alert.signature||'',raw:line};}
  const m=/^\[\w{3} (\w{3}) (\d+) ([\d:.]+) (\d{4})\].*?\[client ([^\]]+?)(?::\d+)?\] ModSecurity: (Warning|Access denied[^.]*)\.(.*)$/.exec(line);if(!m)return null;
  const [h,mi,sec]=m[3].split(':'),at=new Date(Date.UTC(+m[4],MONTH[m[1]],+m[2],+h,+mi,parseFloat(sec))).toISOString();
  const msg=(/\[msg "([^"]*)"\]/.exec(m[7])||[])[1]||'',uri=(/\[uri "([^"]*)"\]/.exec(m[7])||[])[1]||'',id=(/\[id "(\d+)"\]/.exec(m[7])||[])[1]||'';
  return {at,verdict:m[6].startsWith('Access denied')?'block':'detect',flow:`${m[5]}${uri?' → '+uri:''}`,why:(msg||'규칙 일치')+(id?' #'+id:''),raw:line};
 }
 const signals=(device,lines)=>(lines||[]).map(l=>signal(device,l)).filter(Boolean).sort((a,b)=>new Date(b.at)-new Date(a.at));
 const key=s=>s.at+'|'+s.flow+'|'+s.verdict;
 // The strip under the top bar.
 let last=null,timer=0,events=[];const listeners=new Set();
 function strip(){
  let n=document.getElementById('live-strip');
  if(!n){const top=document.querySelector('.topbar');if(!top)return null;n=document.createElement('div');n.id='live-strip';n.hidden=true;n.setAttribute('role','status');n.setAttribute('aria-live','polite');top.after(n);}
  return n;
 }
 function draw(fresh){
  const n=strip();if(!n)return;const now=events[0];if(!now){n.hidden=true;return;}
  const d=describe(now);n.hidden=false;
  n.innerHTML=`<span class="live-now"><span class="live-pulse ${d.tone}"></span><span class="live-text"><b>${e(d.actor)}</b> ${e(d.text)}</span><span class="live-ago">${ago(d.at)}</span></span><span class="live-trail" aria-hidden="true">${events.slice(0,12).map(a=>`<span class="${describe(a).tone}"></span>`).join('')}</span><a class="live-open" href="#audit" data-act="ui.live-open">감사 로그 전체</a>`;
  if(fresh){n.classList.remove('fresh');void n.offsetWidth;n.classList.add('fresh');}
 }
 async function poll(){
  clearTimeout(timer);
  const s=S();
  if(s.authenticated&&s.role==='admin'&&!document.hidden){
   try{const r=await fetch('/core/api/audit',{credentials:'same-origin',cache:'no-store'});
    if(r.ok){const list=(await r.json()).events||[];const top=list[0]?.id;const fresh=last!==null&&top!==last;
     const added=last===null?[]:list.filter(a=>a.id>last);events=list;last=top??last;draw(fresh);
     if(added.length)for(const f of listeners)try{f(added.map(describe),added);}catch{}}}
   catch{}
  }else if(!s.authenticated){events=[];last=null;const n=document.getElementById('live-strip');if(n)n.hidden=true;}
  timer=setTimeout(poll,4000);
 }
 if(window.top===window.self){if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>setTimeout(poll,800));else setTimeout(poll,800);}
 setInterval(()=>{if(events.length)draw(false);},15000);   // keep "n초 전" honest
 return {describe,ago,signals,key,on:f=>listeners.add(f),off:f=>listeners.delete(f),recent:()=>events.map(describe),DEVICE};
})();
