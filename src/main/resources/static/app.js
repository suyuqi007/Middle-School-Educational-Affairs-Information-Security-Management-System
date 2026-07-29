/* 中学教务安全管理系统 - 前端 SPA（纯原生 JS，满足 CSP script-src 'self'） */
(function () {
  'use strict';

  var app = document.getElementById('app');

  /* ---------------- 状态与存储 ----------------
     使用 sessionStorage（按标签页隔离）：支持多标签页同时登录不同账号对比演示，
     且关闭标签页即销毁凭证，降低令牌残留风险 */
  function getToken() { return sessionStorage.getItem('token'); }
  function getUser() {
    try { return JSON.parse(sessionStorage.getItem('user') || 'null'); } catch (e) { return null; }
  }
  function saveAuth(data) {
    sessionStorage.setItem('token', data.token);
    sessionStorage.setItem('user', JSON.stringify({
      username: data.username,
      displayName: data.displayName,
      roles: data.roles || [],
      permissions: data.permissions || [],
      canViewSensitivePlaintext: !!data.canViewSensitivePlaintext
    }));
  }
  function clearAuth() {
    sessionStorage.removeItem('token');
    sessionStorage.removeItem('user');
  }
  function hasPerm(code) {
    var u = getUser();
    return !!u && u.permissions.indexOf(code) >= 0;
  }

  /* ---------------- HTTP 封装 ---------------- */
  function request(method, url, body, extraHeaders) {
    var headers = Object.assign({ 'Content-Type': 'application/json' }, extraHeaders || {});
    var token = getToken();
    if (token) headers['Authorization'] = 'Bearer ' + token;
    if (method !== 'GET') {
      headers['Idempotency-Key'] = (window.crypto && crypto.randomUUID)
        ? crypto.randomUUID() : String(Date.now()) + Math.random();
    }
    return fetch(url, {
      method: method,
      headers: headers,
      body: body == null ? undefined : (typeof body === 'string' ? body : JSON.stringify(body))
    }).then(function (resp) {
      if (resp.status === 401) {
        clearAuth();
        renderLogin('登录状态已失效，请重新登录');
        throw new Error('未认证');
      }
      return resp.json().then(function (json) {
        if (resp.ok && (json.code === undefined || json.code === 200)) return json.data !== undefined ? json.data : json;
        throw new Error(json.message || ('请求失败(' + resp.status + ')'));
      });
    });
  }
  function download(url, filename) {
    var headers = {};
    var token = getToken();
    if (token) headers['Authorization'] = 'Bearer ' + token;
    fetch(url, { headers: headers }).then(function (resp) {
      if (resp.status === 401) { clearAuth(); renderLogin('登录状态已失效'); throw new Error('未认证'); }
      if (!resp.ok) return resp.json().then(function (j) { throw new Error(j.message || '下载失败'); });
      return resp.blob();
    }).then(function (blob) {
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
      URL.revokeObjectURL(a.href);
    }).catch(function (e) { if (e.message !== '未认证') toast(e.message, true); });
  }

  /* ---------------- 工具 ---------------- */
  function esc(v) {
    return v == null ? '' : String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  var toastTimer = null;
  function toast(msg, isErr) {
    var el = document.getElementById('toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'toast';
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.className = 'show' + (isErr ? ' err' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.className = ''; }, 2600);
  }
  function modal(html) {
    var mask = document.createElement('div');
    mask.className = 'modal-mask';
    mask.innerHTML = '<div class="modal">' + html + '</div>';
    document.body.appendChild(mask);
    mask.addEventListener('click', function (e) { if (e.target === mask) mask.remove(); });
    return mask;
  }
  function formVal(root, name) {
    var el = root.querySelector('[name="' + name + '"]');
    return el ? el.value.trim() : '';
  }

  /* ---------------- 登录页 ---------------- */
  var captchaId = null;
  function renderLogin(msg) {
    location.hash = '';
    app.innerHTML =
      '<div class="login-wrap"><div class="login-card">' +
      '<h1>中学教务安全管理系统</h1>' +
      '<div class="sub">基于 RBAC 模型与数据加密 · 安全登录</div>' +
      '<div class="error-msg" id="login-err">' + esc(msg || '') + '</div>' +
      '<div class="form-item"><label>用户名</label><input name="username" autocomplete="username" placeholder="请输入用户名"></div>' +
      '<div class="form-item"><label>口令</label><input name="password" type="password" autocomplete="current-password" placeholder="请输入口令"></div>' +
      '<div class="form-item"><label>验证码</label><div class="captcha-row">' +
      '<input name="captcha" placeholder="输入验证码" maxlength="4">' +
      '<img id="captcha-img" title="点击刷新" alt="验证码"></div></div>' +
      '<button class="btn block" id="btn-login">登 录</button>' +
      '<div class="tip">演示账号（口令均为 School@123）：<br>' +
      'superadmin 超级管理员 / eduadmin 教务员<br>teacher1 教师 / parent1 家长</div>' +
      '</div></div>';
    refreshCaptcha();
    document.getElementById('captcha-img').addEventListener('click', refreshCaptcha);
    document.getElementById('btn-login').addEventListener('click', doLogin);
    app.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !getToken()) doLogin(); });
  }
  function refreshCaptcha() {
    request('GET', 'api/auth/captcha').then(function (data) {
      captchaId = data.captchaId;
      document.getElementById('captcha-img').src = data.image;
    }).catch(function (e) { toast(e.message, true); });
  }
  function doLogin() {
    var err = document.getElementById('login-err');
    err.textContent = '';
    var body = {
      username: formVal(app, 'username'),
      password: formVal(app, 'password'),
      captchaId: captchaId,
      captchaCode: formVal(app, 'captcha')
    };
    if (!body.username || !body.password) { err.textContent = '请输入用户名和口令'; return; }
    request('POST', 'api/auth/login', body).then(function (data) {
      saveAuth(data);
      renderLayout();
      navigate('students');
    }).catch(function (e) {
      if (e.message === '未认证') return;
      err.textContent = e.message;
      refreshCaptcha();
    });
  }

  /* ---------------- 主框架与菜单 ---------------- */
  var MENUS = [
    { key: 'students', label: '学生管理', perm: 'student:view' },
    { key: 'teachers', label: '教师管理', perm: 'teacher:view' },
    { key: 'courses', label: '课程管理', perm: 'course:view' },
    { key: 'scores', label: '成绩管理', perm: 'score:view' },
    { key: 'logs', label: '日志审计', perm: 'audit:view' },
    { key: 'rbac', label: '权限运维', perm: 'rbac:manage' },
    { key: 'blacklist', label: 'IP黑名单', perm: 'blacklist:manage' },
    { key: 'sensitive', label: '敏感授权', perm: 'sensitive:grant' },
    { key: 'backup', label: '数据备份', perm: 'backup:manage' }
  ];
  function renderLayout() {
    var u = getUser();
    var links = MENUS.filter(function (m) { return hasPerm(m.perm); })
      .map(function (m) { return '<a href="#' + m.key + '" data-key="' + m.key + '">' + m.label + '</a>'; })
      .join('');
    app.innerHTML =
      '<div class="layout">' +
      '<aside class="sidebar"><div class="brand">教务安全管理系统</div><nav id="nav">' + links + '</nav></aside>' +
      '<div class="main">' +
      '<div class="topbar">' +
      '<div class="user-info">当前用户：<b>' + esc(u.displayName || u.username) + '</b>' +
      u.roles.map(function (r) { return '<span class="badge">' + esc(r) + '</span>'; }).join('') +
      (u.canViewSensitivePlaintext
        ? '<span class="badge green">可见明文</span>'
        : '<span class="badge amber">脱敏展示</span>') +
      '</div>' +
      '<button class="btn ghost small" id="btn-logout">退出登录</button>' +
      '</div>' +
      '<div class="content" id="page"></div>' +
      '</div></div>';
    document.getElementById('btn-logout').addEventListener('click', function () {
      clearAuth();
      renderLogin('已安全退出');
    });
  }
  function navigate(key) {
    location.hash = key;
    var nav = document.getElementById('nav');
    if (nav) {
      Array.prototype.forEach.call(nav.querySelectorAll('a'), function (a) {
        a.className = a.getAttribute('data-key') === key ? 'active' : '';
      });
    }
    var page = document.getElementById('page');
    page.innerHTML = '<div class="card"><div class="empty">加载中...</div></div>';
    if (key === 'students') pageStudents(page);
    else if (key === 'teachers') pageTeachers(page);
    else if (key === 'courses') pageCourses(page);
    else if (key === 'scores') pageScores(page);
    else if (key === 'logs') pageLogs(page);
    else if (key === 'rbac') pageRbac(page);
    else if (key === 'blacklist') pageBlacklist(page);
    else if (key === 'sensitive') pageSensitive(page);
    else if (key === 'backup') pageBackup(page);
  }
  window.addEventListener('hashchange', function () {
    if (getToken()) navigate(location.hash.replace('#', '') || 'students');
  });

  /* ---------------- 学生管理 ---------------- */
  function pageStudents(page) {
    request('GET', 'api/students').then(function (rows) {
      page.innerHTML =
        '<div class="card"><h2>学生管理</h2>' +
        '<div class="hint-box">身份证、手机号、家长电话与住址在数据库中以 AES-256-GCM 密文存储；' +
        '未获明文授权的账号仅能看到服务端脱敏后的掩码。</div>' +
        '<div class="toolbar"><input id="kw" placeholder="姓名/学号/班级 检索">' +
        '<button class="btn small" id="btn-search">查询</button><div class="spacer"></div>' +
        (hasPerm('student:add') ? '<button class="btn small" id="btn-add">新增学生</button>' : '') +
        (hasPerm('student:export') ? '<button class="btn ghost small" id="btn-export">导出CSV</button>' : '') +
        '</div><div id="tbl"></div></div>';
      renderStudentTable(rows);
      page.querySelector('#btn-search').addEventListener('click', function () {
        request('GET', 'api/students?keyword=' + encodeURIComponent(formVal(page, 'kw') || document.getElementById('kw').value))
          .then(renderStudentTable).catch(function (e) { toast(e.message, true); });
      });
      var addBtn = page.querySelector('#btn-add');
      if (addBtn) addBtn.addEventListener('click', function () { studentForm(null); });
      var expBtn = page.querySelector('#btn-export');
      if (expBtn) expBtn.addEventListener('click', function () { download('api/students/export', 'students.csv'); });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }
  function renderStudentTable(rows) {
    var tbl = document.getElementById('tbl');
    if (!rows.length) { tbl.innerHTML = '<div class="empty">暂无数据</div>'; return; }
    tbl.innerHTML = '<table><thead><tr><th>学号</th><th>姓名</th><th>班级</th><th>年级</th>' +
      '<th>身份证号</th><th>手机号</th><th>家长电话</th><th>住址</th><th>操作</th></tr></thead><tbody>' +
      rows.map(function (r) {
        return '<tr><td>' + esc(r.studentNo) + '</td><td>' + esc(r.name) + '</td><td>' + esc(r.className) +
          '</td><td>' + esc(r.grade) + '</td><td>' + esc(r.idCard) + '</td><td>' + esc(r.phone) +
          '</td><td>' + esc(r.parentPhone) + '</td><td>' + esc(r.address) + '</td><td><div class="ops">' +
          (hasPerm('student:update') ? '<button class="btn small" data-edit="' + r.id + '">编辑</button>' : '') +
          (hasPerm('student:delete') ? '<button class="btn danger small" data-del="' + r.id + '">删除</button>' : '') +
          '</div></td></tr>';
      }).join('') + '</tbody></table>';
    bindRowOps(tbl, rows, studentForm, function (id) {
      request('DELETE', 'api/students/' + id).then(function () {
        toast('删除成功');
        navigate('students');
      }).catch(function (e) { toast(e.message, true); });
    });
  }
  function studentForm(row) {
    var isEdit = !!row;
    var m = modal('<h3>' + (isEdit ? '编辑学生' : '新增学生') + '</h3>' +
      inp('学号', 'studentNo', row && row.studentNo) + inp('姓名', 'name', row && row.name) +
      inp('班级', 'className', row && row.className) + inp('年级', 'grade', row && row.grade) +
      inp('身份证号', 'idCard', row && row.idCard) + inp('手机号', 'phone', row && row.phone) +
      inp('家长电话', 'parentPhone', row && row.parentPhone) + inp('住址', 'address', row && row.address) +
      (isEdit ? '<div class="hint-box">带 * 的掩码值表示未修改，提交后保留原密文。</div>' : '') +
      '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
      '<button class="btn" data-ok>保存</button></div>');
    m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
    m.querySelector('[data-ok]').addEventListener('click', function () {
      var body = {
        studentNo: formVal(m, 'studentNo'), name: formVal(m, 'name'),
        className: formVal(m, 'className'), grade: formVal(m, 'grade'),
        idCard: formVal(m, 'idCard'), phone: formVal(m, 'phone'),
        parentPhone: formVal(m, 'parentPhone'), address: formVal(m, 'address')
      };
      var p = isEdit ? request('PUT', 'api/students/' + row.id, body) : request('POST', 'api/students', body);
      p.then(function () { m.remove(); toast('保存成功'); navigate('students'); })
        .catch(function (e) { toast(e.message, true); });
    });
  }

  /* ---------------- 教师管理 ---------------- */
  function pageTeachers(page) {
    request('GET', 'api/teachers').then(function (rows) {
      page.innerHTML = '<div class="card"><h2>教师管理</h2><div class="toolbar">' +
        '<input id="kw" placeholder="姓名/工号/学科 检索"><button class="btn small" id="btn-search">查询</button>' +
        '<div class="spacer"></div>' +
        (hasPerm('teacher:add') ? '<button class="btn small" id="btn-add">新增教师</button>' : '') +
        (hasPerm('teacher:export') ? '<button class="btn ghost small" id="btn-export">导出CSV</button>' : '') +
        '</div><div id="tbl"></div></div>';
      renderTeacherTable(rows);
      page.querySelector('#btn-search').addEventListener('click', function () {
        request('GET', 'api/teachers?keyword=' + encodeURIComponent(document.getElementById('kw').value))
          .then(renderTeacherTable).catch(function (e) { toast(e.message, true); });
      });
      var addBtn = page.querySelector('#btn-add');
      if (addBtn) addBtn.addEventListener('click', function () { teacherForm(null); });
      var expBtn = page.querySelector('#btn-export');
      if (expBtn) expBtn.addEventListener('click', function () { download('api/teachers/export', 'teachers.csv'); });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }
  function renderTeacherTable(rows) {
    var tbl = document.getElementById('tbl');
    if (!rows.length) { tbl.innerHTML = '<div class="empty">暂无数据</div>'; return; }
    tbl.innerHTML = '<table><thead><tr><th>工号</th><th>姓名</th><th>任教学科</th>' +
      '<th>手机号</th><th>住址</th><th>操作</th></tr></thead><tbody>' +
      rows.map(function (r) {
        return '<tr><td>' + esc(r.teacherNo) + '</td><td>' + esc(r.name) + '</td><td>' + esc(r.subject) +
          '</td><td>' + esc(r.phone) + '</td><td>' + esc(r.address) + '</td><td><div class="ops">' +
          (hasPerm('teacher:update') ? '<button class="btn small" data-edit="' + r.id + '">编辑</button>' : '') +
          (hasPerm('teacher:delete') ? '<button class="btn danger small" data-del="' + r.id + '">删除</button>' : '') +
          '</div></td></tr>';
      }).join('') + '</tbody></table>';
    bindRowOps(tbl, rows, teacherForm, function (id) {
      request('DELETE', 'api/teachers/' + id).then(function () {
        toast('删除成功');
        navigate('teachers');
      }).catch(function (e) { toast(e.message, true); });
    });
  }
  function teacherForm(row) {
    var isEdit = !!row;
    var m = modal('<h3>' + (isEdit ? '编辑教师' : '新增教师') + '</h3>' +
      inp('工号', 'teacherNo', row && row.teacherNo) + inp('姓名', 'name', row && row.name) +
      inp('任教学科', 'subject', row && row.subject) + inp('手机号', 'phone', row && row.phone) +
      inp('住址', 'address', row && row.address) +
      '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
      '<button class="btn" data-ok>保存</button></div>');
    m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
    m.querySelector('[data-ok]').addEventListener('click', function () {
      var body = {
        teacherNo: formVal(m, 'teacherNo'), name: formVal(m, 'name'),
        subject: formVal(m, 'subject'), phone: formVal(m, 'phone'), address: formVal(m, 'address')
      };
      var p = isEdit ? request('PUT', 'api/teachers/' + row.id, body) : request('POST', 'api/teachers', body);
      p.then(function () { m.remove(); toast('保存成功'); navigate('teachers'); })
        .catch(function (e) { toast(e.message, true); });
    });
  }

  /* ---------------- 课程管理 ---------------- */
  function pageCourses(page) {
    request('GET', 'api/courses').then(function (rows) {
      page.innerHTML = '<div class="card"><h2>课程管理</h2><div class="toolbar">' +
        '<input id="kw" placeholder="课程/编码/教师 检索"><button class="btn small" id="btn-search">查询</button>' +
        '<div class="spacer"></div>' +
        (hasPerm('course:add') ? '<button class="btn small" id="btn-add">新增课程</button>' : '') +
        (hasPerm('course:export') ? '<button class="btn ghost small" id="btn-export">导出CSV</button>' : '') +
        '</div><div id="tbl"></div></div>';
      renderCourseTable(rows);
      page.querySelector('#btn-search').addEventListener('click', function () {
        request('GET', 'api/courses?keyword=' + encodeURIComponent(document.getElementById('kw').value))
          .then(renderCourseTable).catch(function (e) { toast(e.message, true); });
      });
      var addBtn = page.querySelector('#btn-add');
      if (addBtn) addBtn.addEventListener('click', function () { courseForm(null); });
      var expBtn = page.querySelector('#btn-export');
      if (expBtn) expBtn.addEventListener('click', function () { download('api/courses/export', 'courses.csv'); });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }
  function renderCourseTable(rows) {
    var tbl = document.getElementById('tbl');
    if (!rows.length) { tbl.innerHTML = '<div class="empty">暂无数据</div>'; return; }
    tbl.innerHTML = '<table><thead><tr><th>课程编码</th><th>课程名称</th><th>任课教师</th>' +
      '<th>年级</th><th>操作</th></tr></thead><tbody>' +
      rows.map(function (r) {
        return '<tr><td>' + esc(r.courseCode) + '</td><td>' + esc(r.courseName) + '</td><td>' +
          esc(r.teacherName) + '</td><td>' + esc(r.grade) + '</td><td><div class="ops">' +
          (hasPerm('course:update') ? '<button class="btn small" data-edit="' + r.id + '">编辑</button>' : '') +
          (hasPerm('course:delete') ? '<button class="btn danger small" data-del="' + r.id + '">删除</button>' : '') +
          '</div></td></tr>';
      }).join('') + '</tbody></table>';
    bindRowOps(tbl, rows, courseForm, function (id) {
      request('DELETE', 'api/courses/' + id).then(function () {
        toast('删除成功');
        navigate('courses');
      }).catch(function (e) { toast(e.message, true); });
    });
  }
  function courseForm(row) {
    var isEdit = !!row;
    var m = modal('<h3>' + (isEdit ? '编辑课程' : '新增课程') + '</h3>' +
      inp('课程编码', 'courseCode', row && row.courseCode) + inp('课程名称', 'courseName', row && row.courseName) +
      inp('任课教师', 'teacherName', row && row.teacherName) + inp('年级', 'grade', row && row.grade) +
      '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
      '<button class="btn" data-ok>保存</button></div>');
    m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
    m.querySelector('[data-ok]').addEventListener('click', function () {
      var body = {
        courseCode: formVal(m, 'courseCode'), courseName: formVal(m, 'courseName'),
        teacherName: formVal(m, 'teacherName'), grade: formVal(m, 'grade')
      };
      var p = isEdit ? request('PUT', 'api/courses/' + row.id, body) : request('POST', 'api/courses', body);
      p.then(function () { m.remove(); toast('保存成功'); navigate('courses'); })
        .catch(function (e) { toast(e.message, true); });
    });
  }

  /* ---------------- 成绩管理 ---------------- */
  function pageScores(page) {
    request('GET', 'api/scores').then(function (rows) {
      page.innerHTML = '<div class="card"><h2>成绩管理</h2>' +
        '<div class="hint-box">成绩为最高敏感等级：密文存储、班级∩学科数据范围收缩，' +
        '且要求令牌签发时间在允许窗口内（超窗须重新登录）。</div>' +
        '<div class="toolbar"><input id="sem" placeholder="学期，如 2025-2026-1">' +
        '<input id="kw" placeholder="姓名/学号/课程 检索"><button class="btn small" id="btn-search">查询</button>' +
        '<div class="spacer"></div>' +
        (hasPerm('score:add') ? '<button class="btn small" id="btn-add">录入成绩</button>' : '') +
        (hasPerm('score:export') ? '<button class="btn ghost small" id="btn-export">导出CSV</button>' : '') +
        '</div><div id="tbl"></div></div>';
      renderScoreTable(rows);
      page.querySelector('#btn-search').addEventListener('click', function () {
        request('GET', 'api/scores?semester=' + encodeURIComponent(document.getElementById('sem').value) +
          '&keyword=' + encodeURIComponent(document.getElementById('kw').value))
          .then(renderScoreTable).catch(function (e) { toast(e.message, true); });
      });
      var addBtn = page.querySelector('#btn-add');
      if (addBtn) addBtn.addEventListener('click', function () { scoreForm(null); });
      var expBtn = page.querySelector('#btn-export');
      if (expBtn) expBtn.addEventListener('click', function () {
        download('api/scores/export?semester=' + encodeURIComponent(document.getElementById('sem').value), 'scores.csv');
      });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }
  function renderScoreTable(rows) {
    var tbl = document.getElementById('tbl');
    if (!rows.length) { tbl.innerHTML = '<div class="empty">暂无数据</div>'; return; }
    tbl.innerHTML = '<table><thead><tr><th>学生</th><th>班级</th><th>课程</th>' +
      '<th>学期</th><th>成绩</th><th>操作</th></tr></thead><tbody>' +
      rows.map(function (r) {
        return '<tr><td>' + esc(r.studentName) + '</td><td>' + esc(r.className) + '</td><td>' +
          esc(r.courseName) + '</td><td>' + esc(r.semester) + '</td><td><b>' + esc(r.score) +
          '</b></td><td><div class="ops">' +
          (hasPerm('score:update') ? '<button class="btn small" data-edit="' + r.id + '">改分</button>' : '') +
          (hasPerm('score:delete') ? '<button class="btn danger small" data-del="' + r.id + '">删除</button>' : '') +
          '</div></td></tr>';
      }).join('') + '</tbody></table>';
    bindRowOps(tbl, rows, function (row) { scoreForm(row); }, function (id) {
      request('DELETE', 'api/scores/' + id).then(function () {
        toast('删除成功');
        navigate('scores');
      }).catch(function (e) { toast(e.message, true); });
    });
  }
  function scoreForm(row) {
    var isEdit = !!row;
    if (isEdit) {
      var m = modal('<h3>修改成绩（' + esc(row.studentName) + ' · ' + esc(row.courseName) + '）</h3>' +
        inp('成绩(0~150)', 'score', row.score) +
        '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
        '<button class="btn" data-ok>保存</button></div>');
      m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
      m.querySelector('[data-ok]').addEventListener('click', function () {
        request('PUT', 'api/scores/' + row.id, { score: formVal(m, 'score') })
          .then(function () { m.remove(); toast('保存成功'); navigate('scores'); })
          .catch(function (e) { toast(e.message, true); });
      });
      return;
    }
    request('GET', 'api/students').then(function (students) {
      var opts = students.map(function (s) {
        return '<option value="' + s.id + '">' + esc(s.name) + '（' + esc(s.className) + '）</option>';
      }).join('');
      var m = modal('<h3>录入成绩</h3>' +
        '<div class="form-item"><label>学生</label><select name="studentId">' + opts + '</select></div>' +
        inp('课程名称', 'courseName', '') + inp('学期', 'semester', '2025-2026-1') +
        inp('成绩(0~150)', 'score', '') +
        '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
        '<button class="btn" data-ok>保存</button></div>');
      m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
      m.querySelector('[data-ok]').addEventListener('click', function () {
        var body = {
          studentId: Number(formVal(m, 'studentId')), courseName: formVal(m, 'courseName'),
          semester: formVal(m, 'semester'), score: formVal(m, 'score')
        };
        request('POST', 'api/scores', body)
          .then(function () { m.remove(); toast('录入成功'); navigate('scores'); })
          .catch(function (e) { toast(e.message, true); });
      });
    }).catch(function (e) { toast(e.message, true); });
  }

  /* ---------------- 日志审计 ---------------- */
  function pageLogs(page) {
    Promise.all([request('GET', 'api/logs/audit'), request('GET', 'api/logs/login')])
      .then(function (res) {
        var audits = res[0], logins = res[1];
        page.innerHTML =
          '<div class="card"><h2>操作审计日志</h2><div id="audit-tbl">' +
          (audits.length ? '<table><thead><tr><th>时间</th><th>账号</th><th>角色快照</th>' +
            '<th>操作</th><th>接口</th><th>方法</th><th>IP</th></tr></thead><tbody>' +
            audits.map(function (r) {
              return '<tr><td>' + esc(fmtTime(r.createdAt)) + '</td><td>' + esc(r.username) + '</td><td>' +
                esc(r.roleCodes) + '</td><td>' + esc(r.operation) + '</td><td>' + esc(r.requestPath) +
                '</td><td>' + esc(r.requestMethod) + '</td><td>' + esc(r.ip) + '</td></tr>';
            }).join('') + '</tbody></table>' : '<div class="empty">暂无审计记录</div>') +
          '</div></div>' +
          '<div class="card"><h2>登录日志</h2><div id="login-tbl">' +
          (logins.length ? '<table><thead><tr><th>时间</th><th>账号</th><th>结果</th>' +
            '<th>失败原因</th><th>IP</th><th>UA</th></tr></thead><tbody>' +
            logins.map(function (r) {
              return '<tr><td>' + esc(fmtTime(r.createdAt)) + '</td><td>' + esc(r.username) + '</td><td>' +
                (r.success ? '<span class="badge green">成功</span>' : '<span class="badge red">失败</span>') +
                '</td><td>' + esc(r.failReason) + '</td><td>' + esc(r.ip) + '</td><td>' +
                esc((r.userAgent || '').slice(0, 60)) + '</td></tr>';
            }).join('') + '</tbody></table>' : '<div class="empty">暂无登录记录</div>') +
          '</div></div>';
      }).catch(function (e) { page.innerHTML = errCard(e); });
  }

  /* ---------------- 权限运维 ---------------- */
  function pageRbac(page) {
    Promise.all([
      request('GET', 'api/admin/users'),
      request('GET', 'api/admin/roles'),
      request('GET', 'api/admin/permissions')
    ]).then(function (res) {
      var users = res[0], roles = res[1], perms = res[2];
      page.innerHTML =
        '<div class="card"><h2>账号与角色</h2>' +
        '<div class="hint-box">调整授权后相关用户权限缓存立即失效，无需重新登录即可生效（下一次请求动态装载）。</div>' +
        '<div id="user-tbl"></div></div>' +
        '<div class="card"><h2>角色权限配置</h2><div id="role-tbl"></div></div>';
      var userTbl = document.getElementById('user-tbl');
      userTbl.innerHTML = '<table><thead><tr><th>账号</th><th>姓名</th><th>状态</th><th>角色</th>' +
        '<th>操作</th></tr></thead><tbody>' +
        users.map(function (u) {
          return '<tr><td>' + esc(u.username) + '</td><td>' + esc(u.displayName) + '</td><td>' +
            (u.enabled ? '<span class="badge green">启用</span>' : '<span class="badge red">禁用</span>') +
            '</td><td>' + (u.roles || []).map(function (r) { return '<span class="badge">' + esc(r) + '</span>'; }).join('') +
            '</td><td><div class="ops">' +
            '<button class="btn small" data-role="' + u.id + '">分配角色</button>' +
            '<button class="btn ghost small" data-toggle="' + u.id + '" data-enabled="' + u.enabled + '">' +
            (u.enabled ? '禁用' : '启用') + '</button>' +
            '<button class="btn ghost small" data-pwd="' + u.id + '">重置口令</button>' +
            '</div></td></tr>';
        }).join('') + '</tbody></table>';
      userTbl.addEventListener('click', function (e) {
        var t = e.target;
        if (t.hasAttribute('data-role')) {
          var uid = Number(t.getAttribute('data-role'));
          var u = users.filter(function (x) { return x.id === uid; })[0];
          assignRoleForm(u, roles);
        } else if (t.hasAttribute('data-toggle')) {
          var uid2 = Number(t.getAttribute('data-toggle'));
          var enable = t.getAttribute('data-enabled') !== 'true';
          request('PUT', 'api/admin/users/' + uid2 + '/enabled', { enabled: enable })
            .then(function () { toast('已' + (enable ? '启用' : '禁用')); navigate('rbac'); })
            .catch(function (er) { toast(er.message, true); });
        } else if (t.hasAttribute('data-pwd')) {
          resetPwdForm(Number(t.getAttribute('data-pwd')));
        }
      });
      var roleTbl = document.getElementById('role-tbl');
      roleTbl.innerHTML = '<table><thead><tr><th>角色编码</th><th>角色名称</th><th>数据范围</th>' +
        '<th>操作</th></tr></thead><tbody>' +
        roles.map(function (r) {
          return '<tr><td>' + esc(r.roleCode) + '</td><td>' + esc(r.roleName) + '</td><td>' +
            esc(r.dataScope) + '</td><td>' +
            '<button class="btn small" data-perm="' + r.id + '">配置权限</button></td></tr>';
        }).join('') + '</tbody></table>';
      roleTbl.addEventListener('click', function (e) {
        if (e.target.hasAttribute('data-perm')) {
          var rid = Number(e.target.getAttribute('data-perm'));
          var role = roles.filter(function (x) { return x.id === rid; })[0];
          assignPermForm(role, perms);
        }
      });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }
  function assignRoleForm(user, roles) {
    var boxes = roles.map(function (r) {
      var checked = (user.roles || []).indexOf(r.roleCode) >= 0 ? ' checked' : '';
      return '<label><input type="checkbox" value="' + r.id + '"' + checked + '>' + esc(r.roleName) + '</label>';
    }).join('');
    var m = modal('<h3>分配角色：' + esc(user.username) + '</h3>' +
      '<div class="checkbox-list">' + boxes + '</div>' +
      '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
      '<button class="btn" data-ok>保存</button></div>');
    m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
    m.querySelector('[data-ok]').addEventListener('click', function () {
      var ids = Array.prototype.map.call(m.querySelectorAll('input:checked'),
        function (i) { return Number(i.value); });
      request('PUT', 'api/admin/users/' + user.id + '/roles', ids)
        .then(function () { m.remove(); toast('角色已更新，权限即时生效'); navigate('rbac'); })
        .catch(function (e) { toast(e.message, true); });
    });
  }
  function assignPermForm(role, perms) {
    request('GET', 'api/admin/roles/' + role.id + '/permissions').then(function (owned) {
      var boxes = perms.map(function (p) {
        var checked = owned.indexOf(p.id) >= 0 ? ' checked' : '';
        return '<label><input type="checkbox" value="' + p.id + '"' + checked + '>' + esc(p.permCode) + '</label>';
      }).join('');
      var m = modal('<h3>配置权限：' + esc(role.roleName) + '</h3>' +
        '<div class="checkbox-list">' + boxes + '</div>' +
        '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
        '<button class="btn" data-ok>保存</button></div>');
      m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
      m.querySelector('[data-ok]').addEventListener('click', function () {
        var ids = Array.prototype.map.call(m.querySelectorAll('input:checked'),
          function (i) { return Number(i.value); });
        request('PUT', 'api/admin/roles/' + role.id + '/permissions', ids)
          .then(function () { m.remove(); toast('权限已更新，全量缓存已失效'); navigate('rbac'); })
          .catch(function (e) { toast(e.message, true); });
      });
    }).catch(function (e) { toast(e.message, true); });
  }
  function resetPwdForm(userId) {
    var m = modal('<h3>重置口令</h3>' + inp('新口令（不少于8位）', 'password', '') +
      '<div class="modal-btns"><button class="btn ghost" data-close>取消</button>' +
      '<button class="btn" data-ok>确定</button></div>');
    m.querySelector('[data-close]').addEventListener('click', function () { m.remove(); });
    m.querySelector('[data-ok]').addEventListener('click', function () {
      request('PUT', 'api/admin/users/' + userId + '/password', { password: formVal(m, 'password') })
        .then(function () { m.remove(); toast('口令已重置'); })
        .catch(function (e) { toast(e.message, true); });
    });
  }

  /* ---------------- IP 黑名单 ---------------- */
  function pageBlacklist(page) {
    request('GET', 'api/admin/blacklist').then(function (rows) {
      page.innerHTML = '<div class="card"><h2>IP 黑名单</h2><div class="toolbar">' +
        '<input id="bip" placeholder="IP 地址"><input id="breason" placeholder="封禁原因">' +
        '<input id="bmin" placeholder="时长(分钟)，留空=永久" type="number">' +
        '<button class="btn small" id="btn-block">封禁</button></div><div id="tbl">' +
        (rows.length ? '<table><thead><tr><th>IP</th><th>原因</th><th>到期时间</th>' +
          '<th>加入时间</th><th>操作</th></tr></thead><tbody>' +
          rows.map(function (r) {
            return '<tr><td>' + esc(r.ip) + '</td><td>' + esc(r.reason) + '</td><td>' +
              (r.expiresAt ? esc(fmtTime(r.expiresAt)) : '<span class="badge red">永久</span>') +
              '</td><td>' + esc(fmtTime(r.createdAt)) + '</td><td>' +
              '<button class="btn ghost small" data-un="' + esc(r.ip) + '">解封</button></td></tr>';
          }).join('') + '</tbody></table>' : '<div class="empty">黑名单为空</div>') +
        '</div></div>';
      page.querySelector('#btn-block').addEventListener('click', function () {
        var minutes = document.getElementById('bmin').value;
        request('POST', 'api/admin/blacklist', {
          ip: document.getElementById('bip').value.trim(),
          reason: document.getElementById('breason').value.trim(),
          minutes: minutes ? Number(minutes) : null
        }).then(function () { toast('已封禁'); navigate('blacklist'); })
          .catch(function (e) { toast(e.message, true); });
      });
      page.querySelector('#tbl').addEventListener('click', function (e) {
        if (e.target.hasAttribute('data-un')) {
          request('DELETE', 'api/admin/blacklist/' + encodeURIComponent(e.target.getAttribute('data-un')))
            .then(function () { toast('已解封'); navigate('blacklist'); })
            .catch(function (er) { toast(er.message, true); });
        }
      });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }

  /* ---------------- 敏感授权 ---------------- */
  function pageSensitive(page) {
    request('GET', 'api/admin/sensitive-grants').then(function (rows) {
      page.innerHTML = '<div class="card"><h2>敏感明文查看授权</h2>' +
        '<div class="hint-box">默认所有账号仅见脱敏掩码（超级管理员除外）。此处授权后，' +
        '该账号可查看身份证、手机号等字段明文；授权可随时撤销，操作全程留痕审计。</div>' +
        '<div class="toolbar"><input id="gname" placeholder="授权账号用户名">' +
        '<button class="btn small" id="btn-grant">授予明文权限</button></div><div id="tbl">' +
        (rows.length ? '<table><thead><tr><th>账号</th><th>授权人</th><th>授权时间</th>' +
          '<th>操作</th></tr></thead><tbody>' +
          rows.map(function (r) {
            return '<tr><td>' + esc(r.username) + '</td><td>' + esc(r.grantedBy) + '</td><td>' +
              esc(fmtTime(r.createdAt)) + '</td><td>' +
              '<button class="btn danger small" data-rv="' + esc(r.id) + '">撤销</button></td></tr>';
          }).join('') + '</tbody></table>' : '<div class="empty">暂无授权记录</div>') +
        '</div></div>';
      page.querySelector('#btn-grant').addEventListener('click', function () {
        var gname = document.getElementById('gname').value.trim();
        if (!gname) { toast('请输入授权账号用户名', true); return; }
        request('POST', 'api/admin/sensitive-grants', { username: gname })
          .then(function () { toast('已授权'); navigate('sensitive'); })
          .catch(function (e) { toast(e.message, true); });
      });
      page.querySelector('#tbl').addEventListener('click', function (e) {
        if (e.target.hasAttribute('data-rv')) {
          request('DELETE', 'api/admin/sensitive-grants/' + encodeURIComponent(e.target.getAttribute('data-rv')))
            .then(function () { toast('已撤销'); navigate('sensitive'); })
            .catch(function (er) { toast(er.message, true); });
        }
      });
    }).catch(function (e) { page.innerHTML = errCard(e); });
  }

  /* ---------------- 数据备份 ---------------- */
  function pageBackup(page) {
    page.innerHTML = '<div class="card"><h2>数据备份与恢复</h2>' +
      '<div class="hint-box">备份文件中的敏感字段保持 AES-GCM 密文形态，文件泄露不暴露明文。</div>' +
      '<div class="toolbar"><button class="btn" id="btn-exp">导出备份 JSON</button></div>' +
      '<h2 style="margin-top:20px">导入备份</h2>' +
      '<textarea class="json-box" id="backup-json" placeholder="粘贴备份 JSON 内容"></textarea>' +
      '<div class="toolbar" style="margin-top:12px"><button class="btn" id="btn-imp">导入</button></div></div>';
    page.querySelector('#btn-exp').addEventListener('click', function () {
      download('api/backup/export', 'backup.json');
    });
    page.querySelector('#btn-imp').addEventListener('click', function () {
      var json = document.getElementById('backup-json').value.trim();
      if (!json) { toast('请粘贴备份内容', true); return; }
      request('POST', 'api/backup/import', json)
        .then(function (r) {
          toast('导入完成：学生' + r.students + ' 教师' + r.teachers + ' 课程' + r.courses + ' 成绩' + r.scores);
        }).catch(function (e) { toast(e.message, true); });
    });
  }

  /* ---------------- 公共渲染 ---------------- */
  function inp(label, name, value) {
    return '<div class="form-item"><label>' + label + '</label>' +
      '<input name="' + name + '" value="' + esc(value || '') + '"></div>';
  }
  function errCard(e) {
    return '<div class="card"><div class="empty">' + esc(e.message) + '</div></div>';
  }
  function fmtTime(t) {
    return t ? String(t).replace('T', ' ').slice(0, 19) : '';
  }
  function bindRowOps(tbl, rows, onEdit, onDel) {
    tbl.addEventListener('click', function (e) {
      var t = e.target;
      if (t.hasAttribute('data-edit')) {
        var id = Number(t.getAttribute('data-edit'));
        onEdit(rows.filter(function (r) { return r.id === id; })[0]);
      } else if (t.hasAttribute('data-del')) {
        if (window.confirm('确认删除该记录？操作将写入审计日志。')) {
          onDel(Number(t.getAttribute('data-del')));
        }
      }
    });
  }

  /* ---------------- 启动 ---------------- */
  if (getToken() && getUser()) {
    renderLayout();
    navigate(location.hash.replace('#', '') || 'students');
  } else {
    renderLogin();
  }
})();
