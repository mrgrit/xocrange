/* SIEM 검색(ADR 0026): Core에 저장된 이벤트를 수집원·필드·값·기간으로 찾는다. 관리자 전용.
   검색어 언어 없이 닫힌 질문만 보낸다(고정 필드, 문자 그대로의 값, 정해진 기간). 결과는 최신순 16건과 전체 건수. */
'use strict';
window.SiemSearch=(()=>{
 const PRODUCERS={modsecurity:'웹 방화벽(ModSecurity)',suricata:'IPS(Suricata)',nftables:'방화벽(nftables)','apache-access':'웹 서버 접근 로그','apache-error':'웹 서버 오류 로그',osquery:'호스트(osquery)',sysmon:'호스트(Sysmon)',auditd:'호스트(auditd)'};
 const FIELDS={'network.source.ip':'출발지 IP','network.destination.ip':'목적지 IP','network.destination.port':'목적지 포트','event.action':'동작','event.outcome':'결과','event.type':'이벤트 유형','rule.id':'규칙 ID','http.request.method':'HTTP 메서드','http.response.status_code':'HTTP 상태 코드','url.path':'URL 경로','process.name':'프로세스','user.name':'사용자','file.path':'파일 경로','host.name':'호스트'};
 const OUTCOME={allowed:'허용',blocked:'차단',observed:'탐지',denied:'거부',success:'성공',failure:'실패'};
 let last={producer:'modsecurity',field:'network.source.ip',match:'contains',value:'',minutes:'60'};
 const opt=(map,value)=>Object.entries(map).map(([k,v])=>`<option value="${esc(k)}" ${k===value?'selected':''}>${esc(v)}</option>`).join('');
 function form(){
  return `<section class="panel siem-panel"><form id="siem-form" class="siem-form" autocomplete="off">
   <label>수집원<select name="producer">${opt(PRODUCERS,last.producer)}</select></label>
   <label>필드<select name="field"><option value="">조건 없음</option>${opt(FIELDS,last.field)}</select></label>
   <label>조건<select name="match">${opt({contains:'포함',equals:'일치'},last.match)}</select></label>
   <label class="siem-value">값<input name="value" maxlength="200" value="${esc(last.value)}" placeholder="예: 192.168.16.99"></label>
   <label>기간<select name="minutes">${opt({'15':'최근 15분','60':'최근 1시간','360':'최근 6시간','1440':'최근 24시간'},last.minutes)}</select></label>
   <button type="submit" class="primary" id="siem-submit">검색</button></form>
   <p class="siem-summary" id="siem-summary">조건을 정하고 검색하세요.</p>
   <div class="table-wrap"><table id="siem-results"><thead><tr><th>시각</th><th>결과</th><th>동작</th><th>출발지</th><th>목적지</th><th>규칙 ID</th><th>요청</th></tr></thead><tbody></tbody></table></div></section>`;
 }
 function row(e){
  const f=e.fields||{},dst=(f['network.destination.ip']||'')+(f['network.destination.port']!=null?':'+f['network.destination.port']:'');
  const req=[f['http.request.method'],f['url.path'],f['http.response.status_code']].filter(x=>x!=null&&x!=='').join(' ')||f['process.name']||f['user.name']||'';
  const out=f['event.outcome']||'';
  return `<tr><td class="mono">${esc(date(f.timestamp||e.observed_at))}</td><td><span class="verdict ${out==='blocked'?'block':out==='allowed'?'pass':'detect'}">${esc(OUTCOME[out]||out)}</span></td><td>${esc(f['event.action']||'')}</td><td class="mono">${esc(f['network.source.ip']||'')}</td><td class="mono">${esc(dst)}</td><td class="mono">${esc(f['rule.id']||'')}</td><td class="mono">${esc(req)}</td></tr>`;
 }
 async function run(values){
  last=Object.assign(last,values);
  const q={producer:last.producer,minutes:String(last.minutes),match:last.match};
  if(last.value&&last.field){q.field=last.field;q.value=last.value;}
  $('siem-summary').textContent='검색 중…';$('siem-submit').disabled=true;
  try{
   const d=await api('siem/search',q);
   $('siem-results').tBodies[0].innerHTML=d.events.map(row).join('')||`<tr><td colspan="7" class="muted">조건에 맞는 이벤트가 없습니다.</td></tr>`;
   $('siem-summary').textContent=`${PRODUCERS[d.query.producer]} · ${d.query.value?`${FIELDS[d.query.field]} ${d.query.match==='equals'?'=':'포함'} "${d.query.value}" · `:''}${d.count}건${d.count>d.events.length?` 중 최신 ${d.events.length}건`:''} · 검색 시각 ${date(d.evaluated_at)}`;
   return d;
  }catch(e){$('siem-summary').textContent='검색하지 못했습니다: '+(e.message||e);throw e;}
  finally{$('siem-submit').disabled=false;}
 }
 async function load(sequence){
  $('system-view').innerHTML=form();
  $('siem-form').onsubmit=ev=>{ev.preventDefault();act(()=>run(Object.fromEntries(new FormData(ev.target))));};
  if(sequence===loadSequence)await run({}).catch(()=>{});
 }
 return {load,run,PRODUCERS,FIELDS};
})();
