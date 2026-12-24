(function () {
  'use strict';

  var sdk = window.ZTEPlusSDK || null;
  var state = {
    status: null,
    interfaces: [],
    tasks: [],
    history: [],
    editingId: '',
    confirmDeleteId: '',
    provider: 'cloudflare',
    recordType: 'AAAA',
    ipSource: 'interface',
    syncingIds: {}
  };

  var PROVIDER_LABELS = {
    cloudflare: 'Cloudflare',
    alidns: '阿里云',
    dnspod: '腾讯云',
    webhook: 'Webhook'
  };

  var STATUS_META = {
    updated: { text: '已更新', cls: 'badge green' },
    unchanged: { text: '无变化', cls: 'badge green' },
    error: { text: '失败', cls: 'badge red' },
    idle: { text: '待同步', cls: 'badge muted' }
  };

  var SOURCE_LABELS = {
    interface: '网卡直读',
    ipv6_prefix_suffix: 'IPv6 前缀+后缀',
    url: '公网探测'
  };

  function el(id) {
    return document.getElementById(id);
  }

  function make(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function syncHeight() {
    if (sdk && typeof sdk.syncHeight === 'function') {
      sdk.syncHeight();
    }
  }

  function apiRequest(relPath, opts) {
    // Always omit leading slash so ZTEPlusSDK routes to THIS plugin's own API.
    var clean = String(relPath || '').replace(/^\/+/, '');
    if (sdk && typeof sdk.api === 'function') {
      return sdk.api(clean, opts);
    }
    return fetch(clean, Object.assign({ credentials: 'same-origin' }, opts)).then(function (res) {
      var isJSON = (res.headers.get('content-type') || '').indexOf('json') >= 0;
      return (isJSON ? res.json() : res.text()).then(function (data) {
        if (!res.ok) {
          throw new Error((data && (data.error || data.message)) || ('HTTP ' + res.status));
        }
        return data;
      });
    });
  }

  function jsonOpts(method, payload) {
    return {
      method: method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {})
    };
  }

  var noticeTimer = 0;
  function showNotice(msg, kind) {
    var box = el('notice');
    box.textContent = msg;
    box.className = 'hint ddns-notice' + (kind ? ' ' + kind : '');
    box.hidden = false;
    if (noticeTimer) clearTimeout(noticeTimer);
    noticeTimer = setTimeout(function () {
      box.hidden = true;
      syncHeight();
    }, 6000);
    syncHeight();
  }

  function formatTime(iso) {
    if (!iso) return '-';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    function pad(n) { return n < 10 ? '0' + n : String(n); }
    return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
      pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function formatCountdown(sec) {
    if (!sec || sec <= 0) return '即将执行';
    if (sec < 60) return '下次检测约 ' + sec + ' 秒后';
    return '下次检测约 ' + Math.ceil(sec / 60) + ' 分钟后';
  }

  function setPressed(containerId, attr, value) {
    var group = el(containerId);
    if (!group) return;
    var buttons = group.querySelectorAll('button');
    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      btn.setAttribute('aria-pressed', btn.getAttribute(attr) === value ? 'true' : 'false');
    }
  }

  function updateFormVisibility() {
    el('prov-cloudflare').hidden = state.provider !== 'cloudflare';
    el('prov-alidns').hidden = state.provider !== 'alidns';
    el('prov-dnspod').hidden = state.provider !== 'dnspod';
    el('prov-webhook').hidden = state.provider !== 'webhook';

    el('label-ttl').textContent = state.provider === 'cloudflare'
      ? 'TTL（秒，1 表示自动）'
      : 'TTL（秒，默认 600）';

    var whMethod = el('f-wh-method').value;
    el('wh-body-wrap').hidden = state.provider !== 'webhook' || whMethod === 'GET';

    // IPv6 prefix+suffix only applies to AAAA.
    var pfxBtn = document.querySelector('#source-pills button[data-source="ipv6_prefix_suffix"]');
    if (pfxBtn) {
      pfxBtn.disabled = state.recordType !== 'AAAA';
    }
    if (state.recordType !== 'AAAA' && state.ipSource === 'ipv6_prefix_suffix') {
      state.ipSource = 'interface';
      setPressed('source-pills', 'data-source', state.ipSource);
    }

    el('src-interface').hidden = state.ipSource !== 'interface';
    el('src-ipv6-prefix').hidden = state.ipSource !== 'ipv6_prefix_suffix';
    el('src-url').hidden = state.ipSource !== 'url';

    setPressed('provider-pills', 'data-provider', state.provider);
    setPressed('type-pills', 'data-type', state.recordType);
    setPressed('source-pills', 'data-source', state.ipSource);
    syncHeight();
  }

  function populateInterfaceSelects(selectedIface, selectedPfxIface) {
    var ifaceSel = el('f-iface');
    var pfxSel = el('f-pfx-iface');
    var curIface = selectedIface || ifaceSel.value || 'auto';
    var curPfx = selectedPfxIface || pfxSel.value || 'auto';

    ifaceSel.textContent = '';
    pfxSel.textContent = '';

    var autoOpt = make('option', '', '自动选择（推荐）');
    autoOpt.value = 'auto';
    ifaceSel.appendChild(autoOpt);

    var autoPfx = make('option', '', '自动选择带 /64 前缀的网卡（推荐）');
    autoPfx.value = 'auto';
    pfxSel.appendChild(autoPfx);

    state.interfaces.forEach(function (ifi) {
      var details = [];
      if (ifi.ipv4 && ifi.ipv4.length) details.push('v4 ' + ifi.ipv4[0]);
      if (ifi.ipv6 && ifi.ipv6.length) details.push('v6 ' + ifi.ipv6[0]);
      var label = ifi.name + (details.length ? '（' + details.join(' / ') + '）' : '（无公网地址）');
      var o = make('option', '', label);
      o.value = ifi.name;
      ifaceSel.appendChild(o);

      var pfxLabel = ifi.name + (ifi.ipv6_prefixes && ifi.ipv6_prefixes.length
        ? '（' + ifi.ipv6_prefixes[0] + '）'
        : '（无 IPv6 /64 前缀）');
      var po = make('option', '', pfxLabel);
      po.value = ifi.name;
      pfxSel.appendChild(po);
    });

    ifaceSel.value = curIface;
    if (!ifaceSel.value) ifaceSel.value = 'auto';
    pfxSel.value = curPfx;
    if (!pfxSel.value) pfxSel.value = 'auto';
  }

  function resetFormPlaceholders() {
    el('f-cf-token').placeholder = '需要 Zone DNS 编辑权限';
    el('f-ali-secret').placeholder = '仅保存在本机 0600 文件';
    el('f-dp-secret').placeholder = '仅保存在本机 0600 文件';
    el('f-wh-url').placeholder = 'https://example.com/hook?ip={ip}&domain={domain}';
    el('f-wh-headers').placeholder = 'Authorization: Bearer your-token';
  }

  function openNewForm() {
    state.editingId = '';
    el('form-title').textContent = '新增域名任务';
    el('f-domain').value = '';
    el('f-name').value = '';
    el('f-ttl').value = '600';
    el('f-cf-token').value = '';
    el('f-cf-zone-id').value = '';
    el('f-cf-zone').value = '';
    el('f-cf-proxied').checked = false;
    el('f-ali-key').value = '';
    el('f-ali-secret').value = '';
    el('f-ali-zone').value = '';
    el('f-dp-key').value = '';
    el('f-dp-secret').value = '';
    el('f-dp-zone').value = '';
    el('f-wh-url').value = '';
    el('f-wh-method').value = 'GET';
    el('f-wh-headers').value = '';
    el('f-wh-body').value = '';
    el('f-ipv6-suffix').value = '';
    el('f-ip-url').value = '';
    el('f-enabled').checked = true;
    el('form-error').hidden = true;
    el('preview-result').className = 'muted';
    el('preview-result').textContent = '保存前可先预览即将写入 DNS 的准确地址。';
    resetFormPlaceholders();

    state.provider = 'cloudflare';
    state.recordType = 'AAAA';
    state.ipSource = state.status && state.status.ipv6_prefix ? 'ipv6_prefix_suffix' : 'interface';
    populateInterfaceSelects('auto', 'auto');
    el('form-card').hidden = false;
    updateFormVisibility();
    el('f-domain').focus();
  }

  function openEditForm(task) {
    state.editingId = task.id;
    el('form-title').textContent = '编辑域名任务：' + task.domain;
    el('f-domain').value = task.domain || '';
    el('f-name').value = task.name || '';
    el('f-ttl').value = String(task.ttl !== undefined ? task.ttl : 600);
    el('f-enabled').checked = !!task.enabled;
    el('form-error').hidden = true;
    el('preview-result').className = 'muted';
    el('preview-result').textContent = '点击左侧按钮可实时预览当前 IP。';
    resetFormPlaceholders();

    el('f-cf-token').value = '';
    el('f-cf-zone-id').value = task.zone_id || '';
    el('f-cf-zone').value = task.zone || '';
    el('f-cf-proxied').checked = !!task.proxied;

    el('f-ali-key').value = task.provider === 'alidns' ? (task.access_key || '') : '';
    el('f-ali-secret').value = '';
    el('f-ali-zone').value = task.zone || '';

    el('f-dp-key').value = task.provider === 'dnspod' ? (task.access_key || '') : '';
    el('f-dp-secret').value = '';
    el('f-dp-zone').value = task.zone || '';

    el('f-wh-url').value = '';
    el('f-wh-method').value = task.webhook_method || 'GET';
    el('f-wh-headers').value = '';
    el('f-wh-body').value = task.webhook_body || '';

    if (task.token_set) {
      el('f-cf-token').placeholder = '已保存 ' + (task.token_masked || '') + '（留空保持不变）';
    }
    if (task.secret_set && task.provider === 'alidns') {
      el('f-ali-secret').placeholder = '已保存 ' + (task.secret_masked || '') + '（留空保持不变）';
    }
    if (task.secret_set && task.provider === 'dnspod') {
      el('f-dp-secret').placeholder = '已保存 ' + (task.secret_masked || '') + '（留空保持不变）';
    }
    if (task.webhook_url_masked) {
      el('f-wh-url').placeholder = '已保存 ' + task.webhook_url_masked + '（留空保持不变）';
    }
    if (task.headers_set) {
      el('f-wh-headers').placeholder = '已保存请求头（同源时留空保留，跨源时需重新填写）';
    }

    el('f-ipv6-suffix').value = task.ipv6_suffix || '';
    el('f-ip-url').value = task.ip_url || '';

    state.provider = task.provider || 'cloudflare';
    state.recordType = task.record_type || 'AAAA';
    state.ipSource = task.ip_source || 'interface';
    populateInterfaceSelects(task.iface || 'auto', task.iface || 'auto');
    el('form-card').hidden = false;
    updateFormVisibility();
  }

  function closeForm() {
    el('form-card').hidden = true;
    state.editingId = '';
    syncHeight();
  }

  function collectFormPayload() {
    var iface = state.ipSource === 'ipv6_prefix_suffix' ? el('f-pfx-iface').value : el('f-iface').value;
    var ttlNum = parseInt(el('f-ttl').value, 10);
    if (isNaN(ttlNum)) ttlNum = state.provider === 'cloudflare' ? 1 : 600;

    var payload = {
      name: el('f-name').value.trim(),
      enabled: el('f-enabled').checked,
      provider: state.provider,
      domain: el('f-domain').value.trim(),
      record_type: state.recordType,
      ttl: ttlNum,
      ip_source: state.ipSource,
      iface: iface || 'auto',
      ipv6_suffix: el('f-ipv6-suffix').value.trim(),
      ip_url: el('f-ip-url').value.trim()
    };

    if (state.provider === 'cloudflare') {
      payload.token = el('f-cf-token').value.trim();
      payload.zone_id = el('f-cf-zone-id').value.trim();
      payload.zone = el('f-cf-zone').value.trim();
      payload.proxied = el('f-cf-proxied').checked;
    } else if (state.provider === 'alidns') {
      payload.access_key = el('f-ali-key').value.trim();
      payload.access_secret = el('f-ali-secret').value.trim();
      payload.zone = el('f-ali-zone').value.trim();
    } else if (state.provider === 'dnspod') {
      payload.access_key = el('f-dp-key').value.trim();
      payload.access_secret = el('f-dp-secret').value.trim();
      payload.zone = el('f-dp-zone').value.trim();
    } else if (state.provider === 'webhook') {
      payload.webhook_url = el('f-wh-url').value.trim();
      payload.webhook_method = el('f-wh-method').value;
      payload.webhook_headers = el('f-wh-headers').value;
      payload.webhook_body = el('f-wh-body').value;
    }
    return payload;
  }

  function renderOverview() {
    var st = state.status;
    if (!st) return;
    el('ov-ipv4').textContent = st.public_ipv4 || '未检测到';
    el('ov-ipv6-prefix').textContent = st.ipv6_prefix || '未检测到';
    el('ov-active').textContent = st.enabled_count + ' / ' + st.task_count;

    var health = el('ov-health');
    if (st.task_count === 0) {
      health.textContent = '待配置';
      health.style.color = '';
    } else if (st.error_count > 0) {
      health.textContent = st.error_count + ' 项异常';
      health.style.color = 'var(--red, #b93232)';
    } else {
      health.textContent = '正常';
      health.style.color = 'var(--green, #13704d)';
    }

    if (document.activeElement !== el('input-interval')) {
      el('input-interval').value = String(st.interval_minutes || 5);
    }
    el('ov-next-sync').textContent = st.enabled_count > 0 ? formatCountdown(st.next_sync_in_s) : '暂无启用任务';
  }

  function renderTasks() {
    var grid = el('task-list');
    grid.textContent = '';
    el('task-count-hint').textContent = '共 ' + state.tasks.length + ' 条';

    if (!state.tasks.length) {
      var emptyCard = make('div', 'card ddns-empty-card');
      emptyCard.appendChild(make('p', 'muted', '还没有配置动态域名任务。添加后将按周期自动检测公网 IP 或 IPv6 动态前缀变化。'));
      var cta = make('button', 'btn primary', '+ 添加第一个域名');
      cta.type = 'button';
      cta.addEventListener('click', openNewForm);
      emptyCard.appendChild(cta);
      grid.appendChild(emptyCard);
      syncHeight();
      return;
    }

    state.tasks.forEach(function (t) {
      var card = make('article', 'card ddns-task-card' + (t.enabled ? '' : ' is-disabled'));

      var top = make('div', 'ddns-task-top');
      var titleBox = make('div', '');
      titleBox.appendChild(make('div', 'ddns-task-domain mono', t.domain));
      if (t.name) {
        titleBox.appendChild(make('div', 'muted', t.name));
      }
      top.appendChild(titleBox);

      var badges = make('div', 'ddns-task-badges');
      badges.appendChild(make('span', t.record_type === 'AAAA' ? 'badge teal' : 'badge blue', t.record_type));
      badges.appendChild(make('span', 'badge violet', PROVIDER_LABELS[t.provider] || t.provider));
      if (!t.enabled) {
        badges.appendChild(make('span', 'badge muted', '已停用'));
      } else {
        var sm = STATUS_META[t.last_status] || STATUS_META.idle;
        badges.appendChild(make('span', sm.cls, sm.text));
      }
      top.appendChild(badges);
      card.appendChild(top);

      var ipBox = make('div', 'ddns-ip-box');
      var srcText = SOURCE_LABELS[t.ip_source] || t.ip_source;
      if (t.ip_source === 'ipv6_prefix_suffix' && t.ipv6_suffix) {
        srcText += '（' + t.ipv6_suffix + '）';
      } else if (t.ip_source === 'interface' && t.iface && t.iface !== 'auto') {
        srcText += '（' + t.iface + '）';
      }
      ipBox.appendChild(make('small', 'muted', '当前同步地址 · ' + srcText));
      ipBox.appendChild(make('div', 'ddns-ip-value mono', t.last_ip || '尚未同步'));
      card.appendChild(ipBox);

      var meta = make('div', 'ddns-task-meta');
      meta.appendChild(make('span', '', '最近同步：' + formatTime(t.last_sync_at)));
      meta.appendChild(make('span', '', t.proxied ? '代理已开' : ('TTL ' + (t.ttl || (t.provider === 'cloudflare' ? 1 : 600)))));
      card.appendChild(meta);

      if (t.last_message) {
        var msg = make('div', 'ddns-task-msg' + (t.last_status === 'error' ? ' is-error' : ' muted'), t.last_message);
        card.appendChild(msg);
      }

      if (state.confirmDeleteId === t.id) {
        var cbar = make('div', 'ddns-confirm-bar');
        cbar.appendChild(make('span', '', '确定删除 ' + t.domain + '？'));
        var cbtns = make('div', 'row');
        var cancelBtn = make('button', 'btn', '取消');
        cancelBtn.type = 'button';
        cancelBtn.addEventListener('click', function () {
          state.confirmDeleteId = '';
          renderTasks();
        });
        var okBtn = make('button', 'btn danger', '确认删除');
        okBtn.type = 'button';
        okBtn.addEventListener('click', function () {
          deleteTask(t.id, t.domain);
        });
        cbtns.appendChild(cancelBtn);
        cbtns.appendChild(okBtn);
        cbar.appendChild(cbtns);
        card.appendChild(cbar);
      } else {
        var actions = make('div', 'ddns-task-actions');
        var syncBtn = make('button', 'btn primary', state.syncingIds[t.id] ? '同步中…' : '立即同步');
        syncBtn.type = 'button';
        syncBtn.disabled = !!state.syncingIds[t.id];
        syncBtn.addEventListener('click', function () { syncTask(t.id); });

        var editBtn = make('button', 'btn', '编辑');
        editBtn.type = 'button';
        editBtn.addEventListener('click', function () { openEditForm(t); });

        var toggleBtn = make('button', 'btn', t.enabled ? '停用' : '启用');
        toggleBtn.type = 'button';
        toggleBtn.addEventListener('click', function () { toggleTaskEnabled(t); });

        var delBtn = make('button', 'btn ghost', '删除');
        delBtn.type = 'button';
        delBtn.addEventListener('click', function () {
          state.confirmDeleteId = t.id;
          renderTasks();
        });

        actions.appendChild(syncBtn);
        actions.appendChild(editBtn);
        actions.appendChild(toggleBtn);
        actions.appendChild(delBtn);
        card.appendChild(actions);
      }

      grid.appendChild(card);
    });
    syncHeight();
  }

  function renderHistory() {
    var empty = el('history-empty');
    var wrap = el('history-wrap');
    var body = el('history-body');
    body.textContent = '';

    if (!state.history.length) {
      empty.hidden = false;
      wrap.hidden = true;
      syncHeight();
      return;
    }
    empty.hidden = true;
    wrap.hidden = false;

    state.history.forEach(function (h) {
      var tr = make('tr');
      tr.appendChild(make('td', 'mono', formatTime(h.time)));

      var tdDomain = make('td');
      tdDomain.appendChild(make('span', 'mono', h.domain));
      tdDomain.appendChild(make('span', 'muted', ' ' + h.record_type));
      tr.appendChild(tdDomain);

      var tdChange = make('td', 'mono');
      if (h.old_ip && h.new_ip && h.old_ip !== h.new_ip) {
        tdChange.appendChild(make('span', 'muted', h.old_ip));
        tdChange.appendChild(make('span', 'ddns-arrow', '→'));
        tdChange.appendChild(make('span', '', h.new_ip));
      } else {
        tdChange.textContent = h.new_ip || h.old_ip || '-';
      }
      tr.appendChild(tdChange);

      var tdSt = make('td');
      var sm = STATUS_META[h.status] || STATUS_META.idle;
      tdSt.appendChild(make('span', sm.cls, sm.text));
      tr.appendChild(tdSt);

      tr.appendChild(make('td', 'muted', h.message || '-'));
      body.appendChild(tr);
    });
    syncHeight();
  }

  function loadAll() {
    return Promise.all([
      apiRequest('api/status'),
      apiRequest('api/tasks'),
      apiRequest('api/history')
    ]).then(function (res) {
      state.status = res[0];
      state.interfaces = (res[0] && res[0].interfaces) || [];
      state.tasks = (res[1] && res[1].tasks) || [];
      state.history = (res[2] && res[2].history) || [];
      renderOverview();
      renderTasks();
      renderHistory();
      if (!el('form-card').hidden) {
        populateInterfaceSelects();
      }
    }).catch(function (err) {
      showNotice('读取状态失败：' + (err.message || err), 'amber');
    });
  }

  function previewIP() {
    var out = el('preview-result');
    var btn = el('btn-preview-ip');
    var iface = state.ipSource === 'ipv6_prefix_suffix' ? el('f-pfx-iface').value : el('f-iface').value;
    btn.disabled = true;
    out.className = 'muted';
    out.textContent = '正在获取当前 IP…';
    apiRequest('api/preview-ip', jsonOpts('POST', {
      record_type: state.recordType,
      ip_source: state.ipSource,
      iface: iface || 'auto',
      ipv6_suffix: el('f-ipv6-suffix').value.trim(),
      ip_url: el('f-ip-url').value.trim()
    })).then(function (res) {
      out.className = 'mono ddns-preview-ok';
      out.textContent = res.ip + (res.detail ? '（' + res.detail + '）' : '');
      syncHeight();
    }).catch(function (err) {
      out.className = 'ddns-preview-err';
      out.textContent = '获取失败：' + (err.message || err);
      syncHeight();
    }).finally(function () {
      btn.disabled = false;
    });
  }

  function saveTask(ev) {
    ev.preventDefault();
    var errBox = el('form-error');
    var saveBtn = el('btn-save-task');
    errBox.hidden = true;

    var payload = collectFormPayload();
    var isEdit = !!state.editingId;
    var path = isEdit ? ('api/tasks/' + encodeURIComponent(state.editingId)) : 'api/tasks';
    var method = isEdit ? 'PUT' : 'POST';

    saveBtn.disabled = true;
    apiRequest(path, jsonOpts(method, payload)).then(function () {
      closeForm();
      showNotice(isEdit ? ('已保存：' + payload.domain) : ('已新增：' + payload.domain), 'blue');
      return loadAll();
    }).catch(function (err) {
      errBox.textContent = err.message || String(err);
      errBox.hidden = false;
      syncHeight();
    }).finally(function () {
      saveBtn.disabled = false;
    });
  }

  function toggleTaskEnabled(task) {
    var payload = {
      name: task.name || '',
      enabled: !task.enabled,
      provider: task.provider,
      domain: task.domain,
      zone: task.zone || '',
      zone_id: task.zone_id || '',
      record_type: task.record_type,
      ttl: task.ttl,
      proxied: !!task.proxied,
      ip_source: task.ip_source,
      iface: task.iface || 'auto',
      ipv6_suffix: task.ipv6_suffix || '',
      ip_url: task.ip_url || '',
      access_key: task.access_key || '',
      webhook_method: task.webhook_method || 'GET',
      webhook_body: task.webhook_body || ''
    };
    apiRequest('api/tasks/' + encodeURIComponent(task.id), jsonOpts('PUT', payload))
      .then(function () {
        showNotice((payload.enabled ? '已启用：' : '已停用：') + task.domain, 'blue');
        return loadAll();
      })
      .catch(function (err) {
        showNotice('操作失败：' + (err.message || err), 'red');
      });
  }

  function deleteTask(id, domain) {
    apiRequest('api/tasks/' + encodeURIComponent(id), { method: 'DELETE' })
      .then(function () {
        state.confirmDeleteId = '';
        showNotice('已删除：' + domain, 'blue');
        return loadAll();
      })
      .catch(function (err) {
        showNotice('删除失败：' + (err.message || err), 'red');
      });
  }

  function syncTask(id) {
    var btnAll = el('btn-sync-all');
    if (id) {
      state.syncingIds[id] = true;
      renderTasks();
    } else {
      btnAll.disabled = true;
      btnAll.textContent = '同步中…';
    }
    apiRequest('api/sync', jsonOpts('POST', id ? { id: id } : {}))
      .then(function (res) {
        var list = (res && res.results) || [];
        var okCount = 0;
        var errCount = 0;
        var firstErr = '';
        list.forEach(function (r) {
          if (r.status === 'error') {
            errCount++;
            if (!firstErr) firstErr = r.domain + '：' + r.message;
          } else {
            okCount++;
          }
        });
        if (!list.length) {
          showNotice('没有需要同步的启用任务。', 'amber');
        } else if (errCount > 0) {
          showNotice('同步完成：成功 ' + okCount + ' 条，失败 ' + errCount + ' 条（' + firstErr + '）', 'red');
        } else {
          showNotice('同步完成：' + okCount + ' 条任务已处理。', 'blue');
        }
        return loadAll();
      })
      .catch(function (err) {
        showNotice('同步失败：' + (err.message || err), 'red');
      })
      .finally(function () {
        if (id) {
          delete state.syncingIds[id];
        } else {
          btnAll.disabled = false;
          btnAll.textContent = '立即全部同步';
        }
        renderTasks();
      });
  }

  function saveInterval(ev) {
    ev.preventDefault();
    var mins = parseInt(el('input-interval').value, 10);
    if (isNaN(mins) || mins < 1 || mins > 1440) {
      showNotice('检测周期请输入 1 到 1440 分钟之间的整数。', 'amber');
      return;
    }
    apiRequest('api/settings', jsonOpts('PUT', { interval_minutes: mins }))
      .then(function () {
        showNotice('检测周期已更新为每 ' + mins + ' 分钟。', 'blue');
        return loadAll();
      })
      .catch(function (err) {
        showNotice('保存周期失败：' + (err.message || err), 'red');
      });
  }

  function bindEvents() {
    el('btn-add-task').addEventListener('click', openNewForm);
    el('btn-close-form').addEventListener('click', closeForm);
    el('btn-cancel-form').addEventListener('click', closeForm);
    el('btn-sync-all').addEventListener('click', function () { syncTask(''); });
    el('btn-refresh').addEventListener('click', loadAll);
    el('btn-preview-ip').addEventListener('click', previewIP);
    el('task-form').addEventListener('submit', saveTask);
    el('settings-form').addEventListener('submit', saveInterval);
    el('f-wh-method').addEventListener('change', updateFormVisibility);

    el('provider-pills').addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-provider]');
      if (!btn) return;
      state.provider = btn.getAttribute('data-provider');
      if (!state.editingId) {
        el('f-ttl').value = state.provider === 'cloudflare' ? '1' : '600';
      }
      updateFormVisibility();
    });

    el('type-pills').addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-type]');
      if (!btn) return;
      state.recordType = btn.getAttribute('data-type');
      updateFormVisibility();
    });

    el('source-pills').addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-source]');
      if (!btn || btn.disabled) return;
      state.ipSource = btn.getAttribute('data-source');
      updateFormVisibility();
    });
  }

  bindEvents();
  loadAll();
})();
