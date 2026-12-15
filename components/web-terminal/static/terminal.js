// Browser terminal page (ADR 0016). The shell runs in the terminal service, not in this tab: a dropped
// connection is reopened with a new ticket and the same shell comes back with its last output.
(function () {
  'use strict';
  var names = { 'attacker': '공격 실습 단말', 'office-pc': '업무용 PC', 'host': 'Core 장비' };
  var $ = function (id) { return document.getElementById(id); };
  var target = location.hash.slice(1), targets = [], socket = null, attempt = 0, timer = null, stopped = false, csrf = '';
  var term = new Terminal({ cursorBlink: true, fontSize: 14, scrollback: 5000, convertEol: false,
    fontFamily: 'Consolas, "D2Coding", "Cascadia Mono", Menlo, monospace',
    theme: { background: '#0f1020', foreground: '#e6e7f2', cursor: '#8f93ff', selectionBackground: '#3a3d63' } });
  var fit = new FitAddon.FitAddon();
  var encoder = new TextEncoder();
  term.loadAddon(fit);
  term.open($('screen'));

  function state(text, kind) { $('state').textContent = text; $('state').className = 'state ' + (kind || ''); }
  function message(text) { $('message').textContent = text || ''; $('message').hidden = !text; }
  function size() {
    try { fit.fit(); } catch (e) { return; }
    if (socket && socket.readyState === 1) socket.send(JSON.stringify({ resize: [term.cols, term.rows] }));
  }

  async function core(path, body) {
    var response = await fetch('/core/api/' + path, { method: body ? 'POST' : 'GET', credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json', 'X-CSRFToken': csrf } : {}, body: body ? JSON.stringify(body) : undefined });
    var data = await response.json().catch(function () { return {}; });
    if (data.csrf_token) csrf = data.csrf_token;
    if (!response.ok) { var problem = new Error(data.error || 'request_failed'); problem.status = response.status; throw problem; }
    return data;
  }

  function later() {
    if (stopped) return;
    attempt += 1;
    if (attempt > 20) { stopped = true; state('연결 끊김', 'off'); message('여러 번 시도했지만 연결되지 않았습니다. 창을 새로 고쳐 다시 시도해 주세요. 실행 중이던 셸은 30분 동안 서버에 남아 있습니다.'); return; }
    var wait = Math.min(15, Math.pow(2, Math.min(attempt, 4)) / 2);
    state('다시 연결 중', 'wait');
    message('연결이 끊어졌습니다. ' + wait + '초 뒤에 다시 연결합니다. 실행 중이던 셸은 서버에 그대로 있습니다.');
    clearTimeout(timer);
    timer = setTimeout(function () { connect(false); }, wait * 1000);
  }

  async function connect(fresh) {
    clearTimeout(timer);
    stopped = false;
    state('연결 중', 'wait');
    var ticket;
    try {
      if (!csrf) {
        var session = await core('session');
        if (!session.authenticated) throw Object.assign(new Error('authentication_required'), { status: 401 });
        targets = (session.terminal || []).concat(session.terminal_host ? ['host'] : []);
        if (targets.indexOf(target) < 0) target = targets[0] || '';
        if (!target) throw Object.assign(new Error('terminal_not_available'), { status: 404 });
        heading();
      }
      ticket = (await core('terminal/ticket', { target: target })).ticket;
    } catch (problem) {
      if (problem.status === 401) { stopped = true; state('로그인 필요', 'off'); message('Core에 로그인한 뒤 이 창을 새로 고쳐 주세요.'); return; }
      if (problem.status === 403 || problem.status === 404) { stopped = true; state('사용할 수 없음', 'off'); message('이 계정으로는 웹 터미널을 열 수 없거나, 실습 단말이 설치되지 않았습니다.'); return; }
      return later();
    }
    var opened = new WebSocket('wss://' + location.host + '/terminal/ws');
    opened.binaryType = 'arraybuffer';
    socket = opened;
    opened.onopen = function () { opened.send(JSON.stringify({ ticket: ticket, fresh: fresh === true })); };
    opened.onmessage = function (event) {
      if (typeof event.data !== 'string') { term.write(new Uint8Array(event.data)); return; }
      var info = JSON.parse(event.data);
      if (info.state === 'attached') {
        attempt = 0;
        term.reset();
        state('연결됨', 'on');
        message(target === 'host' ? '이 장비(Core가 설치된 서버)의 계정과 비밀번호로 로그인합니다. 여기서 실행한 명령은 터미널 기록에 남지 않습니다.' : '');
        size();
        term.focus();
      }
    };
    opened.onclose = function (event) {
      if (socket !== opened) return;
      socket = null;
      if (event.code === 4000) { stopped = true; state('세션 종료', 'off'); message('셸이 끝났습니다. "새 세션"을 누르면 다시 시작합니다.'); return; }
      if (event.code === 4001 && event.reason === 'replaced') { stopped = true; state('다른 창에서 사용 중', 'off'); message('같은 계정의 다른 창이 이 터미널을 이어받았습니다. 이 창에서 계속하려면 창을 새로 고쳐 주세요.'); return; }
      if (event.code === 4429) { stopped = true; state('세션 수 초과', 'off'); message('동시에 열 수 있는 터미널 수를 넘었습니다. 잠시 뒤 다시 시도해 주세요.'); return; }
      later();
    };
  }

  function heading() {
    $('title').textContent = '웹 터미널 · ' + (names[target] || target);
    document.title = (names[target] || target) + ' · 웹 터미널 · xOC Range';
    var box = $('others');
    box.textContent = '';
    targets.filter(function (name) { return name !== target; }).forEach(function (name) {
      var button = document.createElement('button');
      button.type = 'button'; button.textContent = names[name] || name; button.title = (names[name] || name) + ' 터미널로 바꿉니다';
      button.onclick = function () { location.hash = name; };
      box.appendChild(button);
    });
  }

  term.onData(function (data) { if (socket && socket.readyState === 1) socket.send(encoder.encode(data)); });
  window.addEventListener('resize', size);
  window.addEventListener('hashchange', function () { location.reload(); });
  window.addEventListener('online', function () { if (!socket && !stopped) connect(false); });
  $('fresh').onclick = function () {
    stopped = true;
    if (socket) { var old = socket; socket = null; old.close(); }
    connect(true);
  };
  size();
  connect(false);
})();
