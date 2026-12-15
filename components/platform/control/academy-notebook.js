/* Ordered lesson journals. Draft writes never submit a graded battle answer. */
'use strict';
const AcademyNotebook=(()=>{
 const drafts=new Map();let current=null,epoch=0;
 const block=(type='paragraph',text='')=>({id:crypto.randomUUID(),type,text});
 function clear(){epoch++;for(const d of drafts.values())clearTimeout(d.timer);drafts.clear();current=null;}
 function select(lesson){
  const key=lesson.course_id+'/'+lesson.id;
  if(!drafts.has(key))drafts.set(key,{key,cid:lesson.course_id,lid:lesson.id,record:lesson.notebook,blocks:structuredClone(lesson.notebook?.notebook||[block()]),dirty:false,pending:0,error:'',chain:Promise.resolve()});
  current=drafts.get(key);
  if(!current.dirty&&!current.pending&&lesson.notebook&&lesson.notebook.revision!==current.record?.revision){current.record=lesson.notebook;current.blocks=structuredClone(lesson.notebook.notebook);}
  return current;
 }
 function dirty(){return [...drafts.values()].some(d=>d.dirty||d.pending);}
 function status(d){if(d!==current||!$('nb-status'))return;
  const node=$('nb-status');node.textContent=d.error?'저장 실패 · '+d.error:d.pending?'저장 중…':d.dirty?'변경됨 · 자동 저장 대기':d.record?'저장됨 · '+date(d.record.updated_at):'작성하면 자동으로 임시 저장됩니다.';
  node.classList.toggle('nb-error',!!d.error);node.setAttribute('role',d.error?'alert':'status');
 }
 function changed(d){d.dirty=true;d.error='';clearTimeout(d.timer);status(d);d.timer=setTimeout(()=>save(d,'auto').catch(e=>failure(d,e)),2500);}
 function failure(d,e){d.error=e.message;status(d);}
 function queue(d,fn){const generation=epoch;const next=d.chain.catch(()=>{}).then(async()=>{if(generation!==epoch)throw new Error('세션이 변경되었습니다.');return fn(generation);});d.chain=next;return next;}
 async function persist(d,mode='auto',state='draft',generation=epoch){
  const notebook=JSON.stringify(d.blocks),bytes=d.blocks.reduce((n,b)=>n+new TextEncoder().encode(b.text).length,0);
  if(bytes>262144||d.blocks.length>200)throw new Error('노트는 본문 256 KiB, 블록 200개까지 저장할 수 있습니다. 긴 로그는 필요한 구간을 나누어 정리해 주세요.');
  d.pending++;status(d);
  try{
   const r=await api('academy/records'+(d.record?'/'+d.record.id:''),{course:d.cid,lesson:d.lid,mission:'',scope:'lesson',input:'',output:'',interpretation:'',notebook,status:state,revision:d.record?.revision||0,save_mode:mode});
   if(generation!==epoch)return;
   d.record=r;d.dirty=JSON.stringify(d.blocks)!==notebook;d.error='';
  }finally{d.pending--;status(d);}
 }
 function save(d=current,mode='manual',state='draft'){clearTimeout(d.timer);return queue(d,g=>persist(d,mode,state,g));}
 function leave(){for(const d of drafts.values())if(d.dirty&&!d.pending){clearTimeout(d.timer);save(d,'auto').catch(e=>failure(d,e));}}
 async function flush(){for(const d of drafts.values()){clearTimeout(d.timer);await d.chain;if(d.dirty)await save(d,'auto');}}
 function read(record,snapshot=null){const data=snapshot||record,images=record.images||[];
  return `<div class="nb-published">${(data.notebook||[]).map(b=>{
   if(b.type==='image'){const i=images.find(i=>i.id===b.image_id);return i?`<figure><a href="${i.url}" target="_blank" rel="noopener"><img loading="lazy" width="${i.width}" height="${i.height}" src="${i.url}" alt="${esc(b.text||'실습 캡처')}"></a>${b.text?'<figcaption>'+esc(b.text)+'</figcaption>':''}</figure>`:'';}
   return b.type==='heading'?'<h3>'+esc(b.text)+'</h3>':b.type==='code'?'<pre class="ac-code">'+esc(b.text)+'</pre>':'<p>'+esc(b.text)+'</p>';
  }).join('')}</div>`;
 }
 function render(){const d=current;if(!d)return '';
  return `<section class="ac-notebook" id="ac-notebook"><header class="nb-head"><div><strong>나의 실습 노트</strong><small id="nb-status" role="status"></small></div><div><button class="secondary" data-nb-save="draft">지금 저장</button><button class="primary" data-nb-save="complete">작성 완료</button></div></header><p class="nb-intro">실습하며 사용한 명령, 검색식, 전체 결과, 시행착오와 해석을 기록하세요. 글과 캡처를 원하는 순서로 이어 붙일 수 있습니다.</p><div class="nb-tools" aria-label="기록 추가"><button data-nb-add="paragraph">＋ 글</button><button data-nb-add="heading">제목</button><button data-nb-add="code">명령 · 출력</button><label class="nb-file">캡처 추가<input id="nb-file" type="file" multiple accept="image/png,image/jpeg,image/webp"></label>${(session.terminal||[]).length?'<button data-nb-terminal title="웹 터미널에서 실행한 명령과 출력을 노트에 넣습니다">터미널 기록 넣기</button>':''}${session.note_assist?'<button data-nb-assist title="노트의 글과 명령·출력을 AI가 읽기 좋게 정리한 초안을 받습니다">AI 정리 초안</button>':''}<button data-nb-preview>미리보기</button></div><div id="nb-blocks">${d.blocks.map((b,i)=>editBlock(d,b,i)).join('')}</div><button class="nb-append" data-nb-add="paragraph">＋ 이어서 글쓰기</button><p class="nb-hint">Ctrl+V로 캡처 붙여넣기 · 여러 이미지 선택/끌어놓기 · 순서 변경 가능</p><dialog id="nb-preview"><header><strong>실습 노트 미리보기</strong><button data-nb-close>닫기</button></header><div id="nb-preview-body"></div></dialog><dialog id="nb-assist"><header><strong>AI 정리 초안</strong><button data-nb-assist-close>닫기</button></header><div id="nb-assist-body"></div></dialog><dialog id="nb-terminal"><header><strong>터미널 기록 넣기</strong><button data-nb-terminal-close>닫기</button></header><div id="nb-terminal-body"></div></dialog></section>`;
 }
 function editBlock(d,b,i){const image=b.type==='image'?d.record?.images.find(x=>x.id===b.image_id):null;
  return `<section class="nb-block nb-${b.type}" data-nb-block="${b.id}"><div class="nb-block-tools"><small>${i+1} · ${{paragraph:'글',heading:'제목',code:'명령 · 출력',image:'캡처'}[b.type]}</small><span><button data-nb-move="-1" ${i===0?'disabled':''} aria-label="위로 이동">↑</button><button data-nb-move="1" ${i===d.blocks.length-1?'disabled':''} aria-label="아래로 이동">↓</button><button data-nb-remove aria-label="블록 삭제">×</button></span></div>${image?`<a href="${image.url}" target="_blank" rel="noopener"><img loading="lazy" width="${image.width}" height="${image.height}" src="${image.url}" alt="실습 캡처"></a>`:''}<textarea data-nb-text="${b.id}" rows="${b.type==='code'?5:2}" aria-label="${b.type==='image'?'캡처 설명':'실습 '+(b.type==='heading'?'제목':'내용')}" spellcheck="false" placeholder="${b.type==='image'?'이 화면에서 확인한 내용을 설명하세요.':b.type==='code'?'명령과 전체 출력, 로그를 붙여넣으세요.':b.type==='heading'?'구간 제목':'실습 과정과 확인한 내용을 자유롭게 기록하세요.'}">${esc(b.text)}</textarea></section>`;
 }
 function resize(node){if(node.closest('.nb-code'))return;node.style.height='auto';node.style.height=Math.min(900,Math.max(50,node.scrollHeight))+'px';}
 function bind(){if(!$('ac-notebook'))return;status(current);document.querySelectorAll('[data-nb-text]').forEach(resize);$('nb-file').onchange=e=>act(()=>upload([...e.target.files]));}
 function repaint(focus){if(!$('nb-blocks'))return;$('nb-blocks').innerHTML=current.blocks.map((b,i)=>editBlock(current,b,i)).join('');bind();if(focus)document.querySelector(`[data-nb-text="${focus}"]`)?.focus();}
 async function encode(file){
  if(!['image/png','image/jpeg','image/webp'].includes(file.type)||file.size>10*1024*1024)throw new Error('PNG, JPG, WebP 이미지(10 MiB 이하)를 선택해 주세요.');
  const bitmap=await createImageBitmap(file);if(bitmap.width*bitmap.height>40000000){bitmap.close();throw new Error('캡처 크기를 줄여 주세요.');}
  const scale=Math.min(1,2200/Math.max(bitmap.width,bitmap.height)),canvas=document.createElement('canvas');canvas.width=Math.round(bitmap.width*scale);canvas.height=Math.round(bitmap.height*scale);canvas.getContext('2d').drawImage(bitmap,0,0,canvas.width,canvas.height);bitmap.close();
  let blob;for(const quality of [.9,.78,.62,.45]){blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/webp',quality));if(blob&&blob.size<=512*1024)break;}
  if(!blob||blob.size>512*1024)throw new Error('캡처 범위를 줄여 다시 붙여넣어 주세요.');
  return await new Promise((resolve,reject)=>{const r=new FileReader();r.onload=()=>resolve(r.result);r.onerror=reject;r.readAsDataURL(blob);});
 }
 async function upload(files,after=null){
  if(!files.length||!current)return;const d=current;clearTimeout(d.timer);
  return queue(d,async generation=>{
   if(d.blocks.length+files.length>200)throw new Error('노트의 블록은 최대 200개입니다.');
   if((d.record?.images.length||0)+files.length>50)throw new Error('노트 한 편에는 캡처를 최대 50장 보관할 수 있습니다.');
   d.pending++;status(d);
   try{
    await persist(d,'auto','draft',generation);if(generation!==epoch)return;
    for(const file of files){
     const image=await encode(file);if(generation!==epoch)return;
     const previous=new Set(d.record.images.map(i=>i.id));
     const r=await api('academy/records/'+d.record.id+'/images',{image,caption:'실습 캡처',revision:d.record.revision});if(generation!==epoch)return;d.record=r;
     const uploaded=r.images.find(i=>!previous.has(i.id));const b={...block('image'),image_id:uploaded.id};let at=after?d.blocks.findIndex(b=>b.id===after)+1:d.blocks.length;
     d.blocks.splice(at,0,b);after=b.id;d.dirty=true;
     // Each accepted image immediately becomes a persisted document block.
     await persist(d,'auto','draft',generation);if(generation!==epoch)return;
    }
    if(d===current)repaint();
   }catch(e){failure(d,e);if(d===current)repaint();throw e;}finally{d.pending--;status(d);}
  });
 }
 // 웹 터미널(ADR 0016)이 기억하고 있는 명령·종료 코드·출력을 "명령 · 출력" 블록으로 넣는다. 가져오는 것은 이 사용자의 기록뿐이다.
 const terminalNames={attacker:'공격 실습 단말','office-pc':'업무용 PC'};let terminalItems=[];
 const terminalText=r=>'$ '+r.command+(r.interactive?'\n(전체 화면 프로그램이라 출력은 기록하지 않았습니다)':r.output?'\n'+r.output:'')+(r.truncated?'\n… (출력이 길어 앞부분만 기록했습니다)':'')+(r.exit?'\n[종료 코드 '+r.exit+']':'');
 async function terminalRecords(forget=false){
  const items=[];
  for(const target of session.terminal||[]){
   const {ticket}=await api('terminal/ticket',{target,purpose:'records'});
   const response=await fetch('/terminal/records',{credentials:'same-origin',headers:{'X-Xoc-Ticket':ticket,...(forget?{'X-Xoc-Forget':'1'}:{})}});
   if(!response.ok)throw new Error('터미널 기록을 가져오지 못했습니다.');
   for(const r of (await response.json()).records)items.push({...r,target});
  }
  return items.sort((a,b)=>a.at-b.at||a.id-b.id);
 }
 function terminalList(){
  const rows=terminalItems.map((r,i)=>`<label class="nb-term-row"><input type="checkbox" data-nb-term="${i}"><span class="nb-term-main"><span class="nb-term-meta">${esc(terminalNames[r.target]||r.target)} · ${esc(new Date(r.at*1000).toLocaleTimeString('ko-KR'))}${r.exit?` · <span class="nb-term-fail">종료 코드 ${Number(r.exit)}</span>`:''}</span><code>$ ${esc(r.command)}</code>${r.output?`<pre>${esc(r.output.split('\n').slice(0,4).join('\n'))}${r.output.split('\n').length>4?'\n…':''}</pre>`:''}</span></label>`).join('');
  $('nb-terminal-body').innerHTML=terminalItems.length?`<p class="nb-intro">웹 터미널에서 실행한 명령입니다. 노트에 넣을 것을 고르세요. 명령과 출력 전체가 "명령 · 출력" 블록으로 들어갑니다.</p><div class="nb-term-actions"><button data-nb-term-all>전체 선택</button><button data-nb-term-forget title="터미널에 보관된 기록을 지웁니다. 노트에 넣은 내용은 그대로입니다.">기록 비우기</button><button class="primary" data-nb-term-insert>선택한 기록 넣기</button></div><div class="nb-term-list">${rows}</div>`:'<p class="nb-intro">아직 기록이 없습니다. 화면 위쪽의 "웹 터미널"에서 명령을 실행하면 여기에 나타납니다. 기록은 12시간 동안 보관됩니다.</p>';
 }
 document.addEventListener('click',e=>{
  const button=e.target.closest('[data-nb-terminal],[data-nb-terminal-close],[data-nb-term-all],[data-nb-term-insert],[data-nb-term-forget]');if(!button||!current)return;
  act(async()=>{
   if(button.hasAttribute('data-nb-terminal')){terminalItems=await terminalRecords();terminalList();$('nb-terminal').showModal();}
   else if(button.hasAttribute('data-nb-terminal-close'))$('nb-terminal').close();
   else if(button.hasAttribute('data-nb-term-all'))document.querySelectorAll('[data-nb-term]').forEach(box=>{box.checked=true;});
   else if(button.hasAttribute('data-nb-term-forget')){await terminalRecords(true);terminalItems=[];terminalList();notice('터미널 기록을 비웠습니다.');}
   else{
    const chosen=[...document.querySelectorAll('[data-nb-term]:checked')].map(box=>terminalItems[Number(box.dataset.nbTerm)]);
    if(!chosen.length)throw new Error('넣을 기록을 선택해 주세요.');
    const size=text=>new TextEncoder().encode(text).length,texts=chosen.map(terminalText);
    if(current.blocks.length+texts.length>200||current.blocks.reduce((n,b)=>n+size(b.text),0)+texts.reduce((n,t)=>n+size(t),0)>262144)throw new Error('노트는 본문 256 KiB, 블록 200개까지 저장할 수 있습니다. 넣을 기록을 줄여 주세요.');
    const empty=current.blocks.length===1&&current.blocks[0].type==='paragraph'&&!current.blocks[0].text;if(empty)current.blocks.length=0;
    for(const text of texts)current.blocks.push(block('code',text));
    changed(current);repaint();$('nb-terminal').close();notice('터미널 기록 '+texts.length+'개를 노트에 넣었습니다.');
   }
  });
 });
 // AI 정리 초안(ADR 0017): 노트의 글·제목·명령·출력을 권한 있는 모듈에 넘기고, 돌아온 초안을 보여 준다. 노트에 넣을지는 학습자가 정한다.
 const assistErrors={note_empty:'정리할 내용이 없습니다. 글이나 명령·출력을 먼저 기록하세요.',
  no_credentials:'이 Core가 학교 서버(Range Control)에 등록되어 있지 않아 AI 정리를 쓸 수 없습니다.',unreachable:'학교 서버(Range Control)에 연결하지 못했습니다.',refused:'학교 서버가 이 Core의 요청을 받지 않았습니다. 등록 상태를 확인해야 합니다.',not_supported:'학교 서버(Range Control)가 이 기능을 지원하지 않는 버전입니다. 학교 서버를 업데이트해야 합니다.',not_configured:'학교 서버에 AI 모델이 연결되어 있지 않습니다.',quota:'시간당 AI 사용 한도를 넘었습니다. 잠시 뒤 다시 시도하세요.',too_long:'노트가 너무 길어 정리하지 못했습니다.',empty:'정리할 내용이 없습니다.',model_unavailable:'AI 모델이 응답하지 않았습니다.',model_answer:'AI 모델의 답을 쓸 수 없었습니다. 다시 시도해 보세요.',model_error:'AI 모델이 오류를 냈습니다.',invalid_request:'요청을 처리하지 못했습니다.',invalid_draft:'받은 초안의 형식이 올바르지 않아 표시하지 않았습니다.',timeout:'6분 안에 초안이 오지 않았습니다.',failed:'초안을 받지 못했습니다.'};
 let assistRun=0,assistDraft=null;
 function assistIntro(){assistDraft=null;$('nb-assist-body').innerHTML='<p class="nb-intro">이 노트의 <strong>글·제목·명령·출력</strong>을 학교 서버(Range Control)에 연결된 AI 모델에 보내, 읽기 좋게 정리한 초안을 받습니다.</p><ul class="nb-assist-notes"><li>캡처(이미지)는 보내지 않습니다.</li><li>비밀번호·토큰처럼 남에게 보이면 안 되는 값이 노트에 있으면 먼저 지우세요.</li><li>초안은 노트를 바꾸지 않습니다. 받아 본 뒤 노트 아래에 넣을지 정합니다.</li><li>AI가 쓴 설명은 틀릴 수 있습니다. 넣은 뒤 직접 확인하고 고쳐 쓰세요.</li></ul><div class="nb-term-actions"><button class="primary" data-nb-assist-send>보내고 초안 받기</button></div>';}
 function assistFail(code){$('nb-assist-body').innerHTML=`<p class="nb-assist-error" role="alert">${esc(assistErrors[code]||assistErrors.failed)}</p><div class="nb-term-actions"><button data-nb-assist-again>처음으로</button></div>`;}
 async function assistSend(){
  const d=current,run=++assistRun;
  $('nb-assist-body').innerHTML='<p class="nb-assist-wait" role="status">노트를 저장하고 보내는 중…</p>';
  clearTimeout(d.timer);await d.chain.catch(()=>{});if(d.dirty||!d.record)await save(d,'auto');
  if(!d.record)return assistFail('note_empty');
  let asked;
  try{asked=await api('academy/notes/assist',{record:d.record.id});}catch(e){if(run===assistRun&&$('nb-assist-body'))$('nb-assist-body').innerHTML=`<p class="nb-assist-error" role="alert">${esc(e.message)}</p><div class="nb-term-actions"><button data-nb-assist-again>처음으로</button></div>`;return;}
  const started=Date.now();
  while(run===assistRun&&$('nb-assist')?.open){
   $('nb-assist-body').innerHTML=`<p class="nb-assist-wait" role="status">AI가 정리하는 중… ${Math.round((Date.now()-started)/1000)}초${asked.images_not_sent?` · 캡처 ${Number(asked.images_not_sent)}장은 보내지 않았습니다`:''}</p><p class="nb-intro">보통 1분 안팎 걸립니다. 이 창을 닫으면 초안을 받지 않습니다.</p>`;
   await new Promise(resolve=>setTimeout(resolve,2000));
   let r;try{r=await api('academy/notes/assist/'+asked.request_id);}catch(e){continue;}
   if(run!==assistRun)return;
   if(r.status==='failed')return assistFail(r.error);
   if(r.status==='ready'){assistDraft=r;
    const warn=(r.flags.includes('code_not_in_record')?'<p class="nb-assist-error" role="alert">초안의 명령·출력에 노트에 없는 줄이 있습니다. 실제로 실행한 것인지 반드시 확인하세요.</p>':'')+(r.shortened?'<p class="nb-intro">노트가 길어 일부만 보고 정리했습니다.</p>':'');
    $('nb-assist-body').innerHTML=`<div class="nb-term-actions"><span class="nb-assist-model">${r.model?'모델 '+esc(r.model):''}</span><button data-nb-assist-again>버리기</button><button class="primary" data-nb-assist-insert>노트 아래에 넣기</button></div>${warn}<div class="nb-assist-draft">${read({notebook:r.blocks,images:[]})}</div>`;return;}
  }
 }
 document.addEventListener('click',e=>{
  const button=e.target.closest('[data-nb-assist],[data-nb-assist-close],[data-nb-assist-send],[data-nb-assist-again],[data-nb-assist-insert]');if(!button||!current)return;
  act(async()=>{
   if(button.hasAttribute('data-nb-assist')){assistRun++;assistIntro();$('nb-assist').showModal();}
   else if(button.hasAttribute('data-nb-assist-close')){assistRun++;$('nb-assist').close();}
   else if(button.hasAttribute('data-nb-assist-again')){assistRun++;assistIntro();}
   else if(button.hasAttribute('data-nb-assist-send'))await assistSend();
   else if(assistDraft){
    const size=text=>new TextEncoder().encode(text).length,added=[block('paragraph','※ 아래는 AI가 정리한 초안입니다'+(assistDraft.model?'(모델 '+assistDraft.model+')':'')+'. 내용을 확인하고 고쳐 쓰세요.'),...assistDraft.blocks.map(b=>block(b.type,b.text))];
    if(current.blocks.length+added.length>200||current.blocks.reduce((n,b)=>n+size(b.text),0)+added.reduce((n,b)=>n+size(b.text),0)>262144)throw new Error('노트는 본문 256 KiB, 블록 200개까지 저장할 수 있습니다. 노트를 줄인 뒤 다시 넣어 주세요.');
    current.blocks.push(...added);assistDraft=null;changed(current);repaint();$('nb-assist').close();notice('AI 정리 초안을 노트 아래에 넣었습니다. 확인하고 고쳐 쓰세요.');
   }
  });
 });
 document.addEventListener('input',e=>{if(!e.target.matches('[data-nb-text]')||!current)return;const b=current.blocks.find(b=>b.id===e.target.dataset.nbText);if(b){b.text=e.target.value;resize(e.target);changed(current);}});
 document.addEventListener('click',e=>{
  const button=e.target.closest('[data-nb-add],[data-nb-save],[data-nb-move],[data-nb-remove],[data-nb-preview],[data-nb-close]');if(!button||!current)return;
  act(async()=>{
   if(button.hasAttribute('data-nb-add')){if(current.blocks.length>=200)throw new Error('노트의 블록은 최대 200개입니다.');const b=block(button.dataset.nbAdd);current.blocks.push(b);changed(current);repaint(b.id);}
   else if(button.hasAttribute('data-nb-save')){const d=current;try{await save(d,'manual',button.dataset.nbSave);notice(button.dataset.nbSave==='complete'?'실습 노트를 완료했습니다.':'실습 노트를 저장했습니다.');}catch(e){failure(d,e);throw e;}}
   else if(button.hasAttribute('data-nb-preview')){$('nb-preview-body').innerHTML=read({...current.record,notebook:current.blocks});$('nb-preview').showModal();}
   else if(button.hasAttribute('data-nb-close'))$('nb-preview').close();
   else{const id=button.closest('[data-nb-block]').dataset.nbBlock,at=current.blocks.findIndex(b=>b.id===id);if(button.hasAttribute('data-nb-remove'))current.blocks.splice(at,1);else{const target=at+Number(button.dataset.nbMove);if(target>=0&&target<current.blocks.length)[current.blocks[at],current.blocks[target]]=[current.blocks[target],current.blocks[at]];}changed(current);repaint();}
  });
 });
 document.addEventListener('paste',e=>{if(!e.target.closest('#ac-notebook'))return;const files=[...e.clipboardData.items].filter(i=>i.kind==='file'&&i.type.startsWith('image/')).map(i=>i.getAsFile());if(files.length){e.preventDefault();act(()=>upload(files,e.target.closest('[data-nb-block]')?.dataset.nbBlock));}});
 document.addEventListener('dragover',e=>{if(e.target.closest('#ac-notebook')&&[...e.dataTransfer.types].includes('Files'))e.preventDefault();});
 document.addEventListener('drop',e=>{if(!e.target.closest('#ac-notebook')||!e.dataTransfer.files.length)return;e.preventDefault();act(()=>upload([...e.dataTransfer.files],e.target.closest('[data-nb-block]')?.dataset.nbBlock));});
 window.addEventListener('beforeunload',e=>{if(dirty()){e.preventDefault();e.returnValue='';}});
 window.addEventListener('hashchange',leave);
 return {select,render,bind,read,clear,leave,flush,dirty,encode};
})();
