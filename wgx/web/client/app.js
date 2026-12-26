(() => {
  const $ = (id) => document.getElementById(id);
  let pollTimer = null;

  function showToast(msg, isError = false) {
    const box = $('toast-box');
    box.textContent = msg;
    box.classList.remove('hidden', 'toast-err');
    if (isError) box.classList.add('toast-err');
    clearTimeout(box._timer);
    box._timer = setTimeout(() => box.classList.add('hidden'), 5000);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    const method = (opts.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      headers['X-WGX-CSRF'] = '1';
    }
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.json);
    }
    const res = await fetch(path, { method, headers, body: opts.body, credentials: 'same-origin' });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { error: text || res.statusText };
    }
    if (res.status === 401 && path !== '/api/login' && path !== '/api/auth/check') {
      showLogin();
      throw new Error('登录状态已失效，请重新输入 UI Token');
    }
    if (!res.ok) {
      throw new Error(data.error || `请求失败 (${res.status})`);
    }
    return data;
  }

  function showLogin() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    $('login-token').focus();
  }

  function showApp() {
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    loadStatus();
    loadRouting();
    loadLogs();
    if (!pollTimer) {
      pollTimer = setInterval(loadStatus, 3000);
    }
  }

  function escapeHTML(s) {
    return String(s ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');
  }

  function formatBytes(n) {
    const num = Number(n || 0);
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
    return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function stateLabel(st) {
    switch (st) {
      case 'connected': return ['已连接（内核态满速）', 'pill-ok'];
      case 'safe_protected': return ['Safe Connect 保护中（物理网络不断开）', 'pill-warn'];
      case 'verifying_handshake': return ['握手预检中...', 'pill-warn'];
      case 'preflight': return ['HTTPS 443 取号对齐中...', 'pill-warn'];
      default: return ['已断开', 'pill-muted'];
    }
  }

  function renderStatus(s) {
    const [label, pillCls] = stateLabel(s.connectionState);
    $('conn-pill').textContent = label;
    $('conn-pill').className = `pill ${pillCls}`;
    $('hero-state-text').textContent = label;
    $('top-subtitle').textContent = `${s.interfaceName}${s.noTunnel ? ' · 模拟模式' : ''} · 分流: ${s.routeMode}`;

    const isDisconnected = s.connectionState === 'disconnected';
    $('connect-btn').classList.toggle('hidden', !isDisconnected);
    $('disconnect-btn').classList.toggle('hidden', isDisconnected);

    if (s.profile) {
      $('hero-sub').textContent = `当前配置：${s.profile.name} (${s.profile.clientIp} -> ${s.profile.endpoint})`;
      const items = [
        ['设备名', s.profile.name],
        ['隧道 IP', s.profile.clientIp],
        ['服务端节点', `${s.profile.endpoint}:${s.profile.initialPort}`],
        ['会合点 URL', s.profile.rendezvousUrl],
        ['证书校验', s.profile.pinned ? `SPKI Pinning (${s.profile.pinCount} 条)` : '系统标准 CA'],
        ['PSK / 混淆', `${s.profile.hasPsk ? 'PSK 已启用' : '无 PSK'} · ${s.profile.hasObfs ? '已下发混淆密钥' : '无混淆密钥（兼容老服务端）'}`],
      ];
      $('profile-summary').innerHTML = items
        .map(([k, v]) => `<div class="kv-item"><div class="kv-k">${escapeHTML(k)}</div><div class="kv-v">${escapeHTML(v)}</div></div>`)
        .join('');
    } else {
      $('hero-sub').textContent = '请先粘贴并导入服务端生成的 wgx:// 配对码';
      $('profile-summary').innerHTML = '<div class="muted">尚未导入设备配对码</div>';
    }

    const safeAlert = $('safe-alert');
    if (s.lastError) {
      safeAlert.textContent = s.lastError;
      safeAlert.classList.remove('hidden');
    } else {
      safeAlert.classList.add('hidden');
    }

    const activeTr = s.activeTransport || s.transportMode || 'auto';
    const trTag = activeTr === 'tls443'
      ? `TLS 443 兜底${s.tlsBridgeConnected ? ' (已连通)' : ' (重连中)'}`
      : (activeTr === 'obfs_udp' ? 'OBFS UDP' : (activeTr === 'raw_udp' ? 'RAW UDP' : activeTr));
    $('st-port').textContent = activeTr === 'tls443' ? '443 / TLS' : (s.activePort ? `${s.activePort} / UDP` : '--');
    $('st-epoch').textContent = `Epoch #${s.activeEpoch || 0} · ${trTag}`;
    $('st-hs').textContent = s.lastHandshake ? new Date(s.lastHandshake).toLocaleTimeString() : '从未';
    if (s.lastLookup) {
      const ms = Math.round((s.lastLookup.latency || 0) / 1e6);
      $('st-lookup').textContent = `取号 ${s.lastLookup.status} (${ms} ms)`;
    } else {
      $('st-lookup').textContent = '443 取号: --';
    }
    $('st-rate').textContent = `↓ ${formatBytes(s.rxRateBps)}/s  ↑ ${formatBytes(s.txRateBps)}/s`;
    $('st-bytes').textContent = `累计 RX ${formatBytes(s.rxBytes)} / TX ${formatBytes(s.txBytes)}`;
    $('st-mode-label').textContent = s.routeMode;
    $('st-safe-badge').textContent = `Safe Connect: ${s.safeConnect ? '开启' : '关闭'}${s.localProxyActive ? ` · 代理 ${s.localProxyAddr}` : ''}`;

    // Diagnostics panel
    const gw = s.gateway || {};
    const diagKV = [
      ['物理网关状态', gw.found ? `${gw.gateway} (${gw.interfaceName || '网卡'})` : '未检测到或未连接'],
      ['物理本机 IP / MTU', gw.found ? `${gw.localIp || '--'} / MTU ${gw.mtu || '--'}` : '--'],
      ['DNS 分流器', s.dnsProxyActive ? `运行中 (${s.dnsProxyAddr})` : '未启用'],
      ['本地 SOCKS5/HTTP', s.localProxyActive ? `运行中 (${s.localProxyAddr})` : '关闭'],
    ];
    $('diag-gateway-kv').innerHTML = diagKV
      .map(([k, v]) => `<div class="kv-item"><div class="kv-k">${escapeHTML(k)}</div><div class="kv-v">${escapeHTML(v)}</div></div>`)
      .join('');

    const routes = s.appliedRoutes || [];
    $('diag-route-count').textContent = String(routes.length);
    $('diag-routes').innerHTML = routes.length
      ? routes.map((r) => `<span class="tag-chip">${escapeHTML(r)}</span>`).join('')
      : '<span class="muted">当前无活跃下发路由</span>';
  }

  async function loadStatus() {
    try {
      const s = await api('/api/status');
      renderStatus(s);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadRouting() {
    try {
      const r = await api('/api/routing');
      $('rt-transport-mode').value = r.transportMode || 'auto';
      const radio = document.querySelector(`input[name="routeMode"][value="${r.routeMode || 'exclude_lan'}"]`);
      if (radio) radio.checked = true;
      $('rt-custom-mode').value = r.customMode || 'bypass';
      $('rt-custom-exclude-lan').checked = !!r.customExcludeLAN;
      $('rt-cidrs').value = (r.customCidrs || []).join('\n');
      $('rt-domains').value = (r.customDomains || []).join('\n');
      $('rt-safe-connect').checked = !!r.safeConnect;
      $('rt-safe-timeout').value = r.safeConnectTimeoutSec || 5;
      $('rt-killswitch').checked = !!r.killSwitch;
      $('rt-dns-enabled').checked = !!r.dnsProxyEnabled;
      $('rt-dns-listen').value = r.dnsProxyListenAddr || '127.0.0.53:53';
      $('rt-direct-dns').value = r.directDns || '223.5.5.5:53';
      $('rt-localproxy-enabled').checked = !!r.localProxyEnabled;
      $('rt-localproxy-addr').value = r.localProxyAddr || '127.0.0.1:10808';
      $('rt-localproxy-mode').value = r.localProxyMode || 'auto';
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadLogs() {
    try {
      const data = await api('/api/logs?limit=200');
      const entries = data.entries || [];
      $('logs-box').innerHTML = entries.length
        ? entries.map((e) => `<div class="log-row log-lvl-${escapeHTML(e.level)}">[${escapeHTML(new Date(e.time).toLocaleString())}] [${escapeHTML(e.level)}] [${escapeHTML(e.component)}] ${escapeHTML(e.message)}</div>`).join('')
        : '<div class="muted">暂无日志</div>';
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function collectRoutingPayload() {
    const modeRadio = document.querySelector('input[name="routeMode"]:checked');
    const splitLines = (txt) => txt.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    return {
      transportMode: $('rt-transport-mode').value || 'auto',
      routeMode: modeRadio ? modeRadio.value : 'exclude_lan',
      customMode: $('rt-custom-mode').value,
      customExcludeLan: $('rt-custom-exclude-lan').checked,
      customCidrs: splitLines($('rt-cidrs').value),
      customDomains: splitLines($('rt-domains').value),
      safeConnect: $('rt-safe-connect').checked,
      safeConnectTimeoutSec: Number.parseInt($('rt-safe-timeout').value, 10) || 5,
      killSwitch: $('rt-killswitch').checked,
      dnsProxyEnabled: $('rt-dns-enabled').checked,
      dnsProxyListenAddr: $('rt-dns-listen').value.trim(),
      directDns: $('rt-direct-dns').value.trim(),
      localProxyEnabled: $('rt-localproxy-enabled').checked,
      localProxyAddr: $('rt-localproxy-addr').value.trim(),
      localProxyMode: $('rt-localproxy-mode').value,
    };
  }

  // Navigation
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $(`tab-${btn.dataset.tab}`).classList.add('active');
      if (btn.dataset.tab === 'diag') loadLogs();
    });
  });

  // Auth
  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('login-error').classList.add('hidden');
    try {
      await api('/api/login', { method: 'POST', json: { token: $('login-token').value.trim() } });
      $('login-token').value = '';
      showApp();
    } catch (err) {
      $('login-error').textContent = err.message;
      $('login-error').classList.remove('hidden');
    }
  });

  $('logout-btn').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST' }).catch(() => {});
    showLogin();
  });

  $('refresh-btn').addEventListener('click', () => { loadStatus(); loadRouting(); loadLogs(); });
  $('refresh-logs-btn').addEventListener('click', loadLogs);

  // Import, Connect, Disconnect, Recover
  $('import-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/import', { method: 'POST', json: { uri: $('import-uri-input').value.trim() } });
      $('import-uri-input').value = '';
      renderStatus(res.status);
      loadRouting();
      showToast('配对码已导入成功！');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('connect-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/connect', { method: 'POST' });
      renderStatus(res.status);
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('disconnect-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/disconnect', { method: 'POST' });
      renderStatus(res.status);
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('emergency-recover-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/recover', { method: 'POST' });
      renderStatus(res.status);
      loadLogs();
      showToast('已撤销所有隧道路由并恢复物理网络');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('export-diag-btn').addEventListener('click', async () => {
    try {
      const data = await api('/api/diagnostics');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `wgx-client-diagnostics-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('已导出脱敏诊断包 (JSON)');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Routing form & presets
  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const area = $('rt-domains');
      const cur = area.value.trim();
      const extra = btn.dataset.preset === 'cn'
        ? '.cn\n*.qq.com\n*.taobao.com\n*.jd.com\n*.bilibili.com'
        : '*.openai.com\n*.anthropic.com\nclaude.ai\n*.googleapis.com';
      area.value = cur ? `${cur}\n${extra}` : extra;
    });
  });

  $('preview-routes-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/routing/preview', { method: 'POST', json: collectRoutingPayload() });
      const box = $('route-preview-box');
      const routes = res.routes || [];
      box.innerHTML = `<div class="muted">共 ${routes.length} 条 CIDR 路由：</div>` +
        routes.map((r) => `<div class="log-row">${escapeHTML(r)}</div>`).join('');
      box.classList.remove('hidden');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('routing-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/routing', { method: 'POST', json: collectRoutingPayload() });
      renderStatus(res.status);
      showToast('分流规则已保存并应用');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Boot check
  (async () => {
    try {
      const auth = await api('/api/auth/check');
      if (auth.authenticated) {
        showApp();
      } else {
        showLogin();
      }
    } catch (_) {
      showLogin();
    }
  })();
})();
