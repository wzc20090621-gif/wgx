(() => {
  const $ = (id) => document.getElementById(id);

  let currentPairingPeerId = null;
  let refreshTimer = null;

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
    const res = await fetch(path, {
      method,
      headers,
      body: opts.body,
      credentials: 'same-origin',
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { error: text || res.statusText };
    }
    if (res.status === 401 && path !== '/api/login' && path !== '/api/auth/check') {
      showLogin();
      throw new Error('登录状态已过期，请重新输入 Admin Token');
    }
    if (!res.ok) {
      throw new Error(data.error || `请求失败 (${res.status})`);
    }
    return data;
  }

  function showLogin() {
    if (refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = null;
    }
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
    $('login-token').focus();
  }

  function showApp() {
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    loadAll();
    if (!refreshTimer) {
      refreshTimer = setInterval(() => {
        loadStatus();
        loadPeers();
        loadUpstream();
      }, 6000);
    }
  }

  function formatBytes(n) {
    const num = Number(n || 0);
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
    return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function formatTime(iso) {
    if (!iso) return '从未';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '从未';
    return d.toLocaleString();
  }

  function escapeHTML(s) {
    return String(s ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');
  }

  async function loadStatus() {
    try {
      const s = await api('/api/status');
      $('top-subtitle').textContent = `${s.interfaceName} (${s.subnet}) · 会合点 ${s.rendezvousListenAddr}`;
      const livePill = $('live-pill');
      const isChained = s.serverMode === 'chained';
      const up = s.upstream || {};
      if (s.tunnelError) {
        livePill.textContent = '驱动异常';
        livePill.className = 'pill pill-err';
      } else if (s.noTunnel) {
        livePill.textContent = isChained ? '二跳模拟 (--no-tunnel)' : '模拟模式 (--no-tunnel)';
        livePill.className = 'pill pill-warn';
      } else if (isChained) {
        if (up.connected) {
          livePill.textContent = '二跳级联运行中';
          livePill.className = 'pill pill-ok';
        } else {
          livePill.textContent = '二跳等待握手';
          livePill.className = 'pill pill-warn';
        }
      } else {
        livePill.textContent = 'WireGuardNT 运行中';
        livePill.className = 'pill pill-ok';
      }

      $('ov-port').textContent = `${s.livePort || s.configuredPort} / UDP`;
      $('ov-epoch').textContent = `Epoch #${s.epoch} · 上次切换: ${s.lastRotationUnix ? new Date(s.lastRotationUnix * 1000).toLocaleString() : '从未'}`;
      $('ov-rv-addr').textContent = s.rendezvousListenAddr || '--';
      const certMode = (s.tls && s.tls.mode) || '--';
      $('ov-tls-mode').textContent = `TLS: ${certMode}${s.tls && s.tls.acmeDomain ? ` (${s.tls.acmeDomain})` : ''}`;
      $('ov-peers').textContent = `${s.peerOnline} 在线 / ${s.peerEnabled} 启用 (${s.peerTotal} 台)`;
      $('ov-traffic').textContent = `RX ${formatBytes(s.totalRxBytes)} / TX ${formatBytes(s.totalTxBytes)}`;

      if (s.tunnelError) {
        $('ov-tunnel-state').textContent = '错误';
      } else if (s.noTunnel) {
        $('ov-tunnel-state').textContent = isChained ? '二跳模拟' : '内存模拟';
      } else if (isChained) {
        $('ov-tunnel-state').textContent = '二跳级联 (双 WGX)';
      } else {
        $('ov-tunnel-state').textContent = '内核态直连落地';
      }
      const nn = s.netNat || {};
      if (isChained) {
        const upLabel = up.endpoint ? `${up.endpoint}:${up.activePort || up.initialPort || '--'}` : '--';
        $('ov-netnat').textContent = `二跳出口: ${upLabel} (${up.connected ? '已握手' : (up.state || '连接中')})`;
      } else {
        $('ov-netnat').textContent = `NetNat: ${nn.message || '--'}`;
      }

      const tr = s.transport || {};
      const trLabel = tr.obfsEnabled
        ? `UDP 混淆已开${tr.allowLegacyRaw ? ' + 兼容老客户端' : ' (仅混淆)'} · TLS 443 ${tr.tlsBridgeEnabled ? `已开 (${tr.tlsBridgeActiveCount || 0} 在线)` : '关闭'}`
        : `UDP 原始直连 · TLS 443 ${tr.tlsBridgeEnabled ? `已开 (${tr.tlsBridgeActiveCount || 0} 在线)` : '关闭'}`;
      const details = [
        ['运行转发模式', isChained ? '二跳级联中转（内置双 WGX + L3 NAT，免改系统路由）' : '单跳直连落地（WireGuardNT 内核态 + NetNat）'],
        ['抗 DPI 传输状态', trLabel],
        ['服务端公钥', s.serverPublicKey],
        ['公网 Endpoint', s.publicEndpoint || '未配置（请在「端口与安全」填写）'],
        ['会合点对外 URL', s.rendezvousPublicUrl || '(自动按 Endpoint 生成)'],
        ['本地 Web 控制台', s.webListenAddr],
        ['端口池范围', `${s.portPoolStart} - ${s.portPoolEnd}`],
        ['活跃 SPKI 指纹', (s.activePins && s.activePins.join(', ')) || '无（ACME 公信 CA 模式）'],
      ];
      if (isChained && up.endpoint) {
        details.push(['二跳落地节点', `${up.name || 'Hop2'} (${up.endpoint}:${up.activePort || '--'} · 分配 IP ${up.clientIp || '--'})`]);
      }
      if (s.tunnelError) {
        details.push(['驱动错误信息', s.tunnelError]);
      }
      $('ov-details').innerHTML = details
        .map(([k, v]) => `<div class="kv-item"><div class="kv-k">${escapeHTML(k)}</div><div class="kv-v">${escapeHTML(v)}</div></div>`)
        .join('');

      const blocked = s.blockedPorts || [];
      $('ov-blocked-summary').textContent = `永久禁用端口: ${blocked.length ? blocked.join(', ') : '无'}`;

      const badList = s.badPorts || [];
      $('ov-badports').innerHTML = badList.length
        ? badList.map((b) => `<span class="pill pill-warn">UDP ${b.port} (解封: ${formatTime(b.expiresAt)})</span>`).join('')
        : '<span class="muted">当前无 24 小时封锁端口</span>';
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadPeers() {
    try {
      const data = await api('/api/peers');
      const peers = data.peers || [];
      $('peers-count').textContent = `${peers.length} 台设备`;
      const tbody = $('peers-tbody');
      if (!peers.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="muted">尚未添加设备，请在上方创建。</td></tr>';
        return;
      }
      tbody.innerHTML = peers.map((p) => {
        let statusBadge = '<span class="pill pill-muted">离线</span>';
        if (!p.enabled) {
          statusBadge = '<span class="pill pill-err">已禁用</span>';
        } else if (p.online) {
          statusBadge = '<span class="pill pill-ok">在线</span>';
        }
        const keyState = p.keyHidden ? '私钥已擦除' : '可导出配对码';
        const toggleLabel = p.enabled ? '禁用' : '启用';
        let trBadge = '';
        if (p.transport === 'obfs') trBadge = '<span class="pill pill-ok">OBFS</span> ';
        else if (p.transport === 'tls443') trBadge = '<span class="pill pill-warn">TLS 443</span> ';
        else if (p.transport === 'raw') trBadge = '<span class="pill pill-muted">RAW 兼容</span> ';
        return `
          <tr>
            <td><strong>${escapeHTML(p.name)}</strong><div class="muted" style="font-size:11px">${escapeHTML(p.publicKey.slice(0, 16))}...</div></td>
            <td><code>${escapeHTML(p.address)}</code></td>
            <td>${statusBadge} ${trBadge}<div class="muted" style="font-size:11px">${p.lastHandshake ? formatTime(p.lastHandshake) : '未握手'}</div></td>
            <td><span class="muted" style="font-size:12px">↓ ${formatBytes(p.rxBytes)}<br>↑ ${formatBytes(p.txBytes)}</span></td>
            <td>${p.hasPresharedKey ? '<span class="pill pill-ok">PSK</span> ' : ''}<span class="muted" style="font-size:12px">${escapeHTML(keyState)}</span></td>
            <td>
              <div class="actions">
                ${p.hasPrivateKey ? `<button class="btn btn-sm btn-primary" data-act="pairing" data-id="${escapeHTML(p.id)}">配对二维码</button>` : ''}
                <button class="btn btn-sm btn-ghost" data-act="rotate-keys" data-id="${escapeHTML(p.id)}">重签密钥</button>
                <button class="btn btn-sm btn-ghost" data-act="toggle" data-id="${escapeHTML(p.id)}">${toggleLabel}</button>
                <button class="btn btn-sm btn-danger" data-act="delete" data-id="${escapeHTML(p.id)}" data-name="${escapeHTML(p.name)}">删除</button>
              </div>
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadTLS() {
    try {
      const data = await api('/api/tls');
      const info = data.info || {};
      const cfg = data.config || {};
      const items = [
        ['当前模式', info.mode || cfg.mode || '--'],
        ['证书主题', info.subject || (info.acmeDomain ? `ACME: ${info.acmeDomain}` : '--')],
        ['SAN 域名 / IP', [...(info.dnsNames || []), ...(info.ipAddresses || [])].join(', ') || '--'],
        ['到期时间', info.notAfter ? `${formatTime(info.notAfter)} (剩余 ${info.daysRemaining} 天)` : (info.mode === 'acme' ? '首次 HTTPS 访问时自动签发' : '--')],
        ['SPKI SHA-256 Pin', info.spkiPin || '--'],
        ['配置允许指纹', (data.activePins && data.activePins.join(', ')) || '无（使用系统受信任 CA）'],
      ];
      $('tls-current-info').innerHTML = items
        .map(([k, v]) => `<div class="kv-item"><div class="kv-k">${escapeHTML(k)}</div><div class="kv-v">${escapeHTML(v)}</div></div>`)
        .join('');
      if (cfg.selfSignedHosts && cfg.selfSignedHosts.length && !$('tls-self-hosts').value) {
        $('tls-self-hosts').value = cfg.selfSignedHosts.join(', ');
      }
      if (cfg.acmeDomain) $('tls-acme-domain').value = cfg.acmeDomain;
      if (cfg.acmeEmail) $('tls-acme-email').value = cfg.acmeEmail;
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadSettings() {
    try {
      const s = await api('/api/settings');
      $('set-endpoint').value = s.publicEndpoint || '';
      $('set-rv-url').value = s.rendezvousPublicUrl || '';
      $('set-rv-listen').value = s.rendezvousListenAddr || ':8443';
      $('set-rv-sni').value = s.rendezvousSni || '';
      $('set-http01').value = s.httpChallengeAddr || '';
      if (s.httpChallengeAddr && !$('tls-acme-http-addr').value) {
        $('tls-acme-http-addr').value = s.httpChallengeAddr;
      }
      $('set-pool-start').value = s.portPoolStart || 22000;
      $('set-pool-end').value = s.portPoolEnd || 22999;
      $('set-blocked-ports').value = (s.blockedPorts || []).join(', ');
      $('set-rot-cd').value = s.rotationCooldownSec ?? 300;
      $('set-peer-cd').value = s.perPeerCooldownSec ?? 30;
      $('set-bad-ttl').value = s.badPortTtlSec ?? 86400;
      $('set-gate-sec').value = s.activeGateSec ?? 210;
      $('set-gate-enabled').checked = !!s.activeGateEnabled;
      $('set-route-mode').value = s.defaultRouteMode || 'exclude_lan';
      $('set-dns').value = (s.dns || []).join(', ');
      $('set-obfs-enabled').checked = s.obfsEnabled !== false;
      $('set-allow-legacy-raw').checked = s.allowLegacyRaw !== false;
      $('set-tls-bridge').checked = s.tlsBridgeEnabled !== false;
      $('set-obfs-junk').value = s.obfsJunk ?? 3;
      $('set-obfs-pad').value = s.obfsPad ?? 64;
      $('set-default-transport').value = s.defaultTransportMode || 'auto';
      $('set-regen-obfs-key').checked = false;
      $('set-page-template').value = s.pageTemplate || '';
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadLogs() {
    try {
      const data = await api('/api/logs?limit=200');
      const entries = data.entries || [];
      $('logs-box').innerHTML = entries.length
        ? entries.map((e) => `<div class="log-row log-lvl-${escapeHTML(e.level)}">[${escapeHTML(formatTime(e.time))}] [${escapeHTML(e.level)}] [${escapeHTML(e.component)}] ${escapeHTML(e.message)}</div>`).join('')
        : '<div class="muted">暂无日志记录</div>';
    } catch (err) {
      showToast(err.message, true);
    }
  }

  let latestUpstreamState = null;

  async function loadUpstream() {
    try {
      const u = await api('/api/upstream');
      latestUpstreamState = u;

      const pill = $('up-state-pill');
      if (!u.configured) {
        pill.textContent = '未配置二跳';
        pill.className = 'pill pill-muted';
      } else if (!u.enabled) {
        pill.textContent = '已停用（当前直连落地）';
        pill.className = 'pill pill-muted';
      } else if (u.connected) {
        pill.textContent = '二跳已联通';
        pill.className = 'pill pill-ok';
      } else if (u.lastError) {
        pill.textContent = '二跳异常 / 自愈中';
        pill.className = 'pill pill-err';
      } else {
        pill.textContent = '二跳握手中';
        pill.className = 'pill pill-warn';
      }

      const toggleBtn = $('up-toggle-btn');
      toggleBtn.textContent = u.enabled ? '停用二跳（切回直连落地）' : '启用二跳级联';
      toggleBtn.className = u.enabled ? 'btn btn-warn' : 'btn btn-primary';
      toggleBtn.disabled = !u.configured;
      $('up-sync-btn').disabled = !u.enabled;
      $('up-clear-btn').disabled = !u.configured;

      if (document.activeElement !== $('up-set-mtu')) {
        $('up-set-mtu').value = u.mtu || 1380;
      }
      $('up-set-p2p').checked = !!u.allowPeerToPeer;
      if (document.activeElement !== $('up-import-mtu')) {
        $('up-import-mtu').value = u.mtu || 1380;
      }

      const nat = u.nat || {};
      const lookup = u.lastLookup || null;
      const lookupStr = lookup
        ? `${lookup.status || '--'} (port=${lookup.port || 0}, epoch=${lookup.epoch || 0}, ${Math.round((lookup.latency || 0) / 1e6)} ms)`
        : '尚未执行';

      const items = [
        ['配置状态', u.configured ? (u.enabled ? '已启用二跳级联中转' : '已导入配对码（当前未启用）') : '尚未导入二跳配对码'],
        ['二跳节点名称', u.name || '--'],
        ['二跳 Endpoint', u.endpoint ? `${u.endpoint} (分配隧道 IP: ${u.clientIp || '--'})` : '--'],
        ['二跳活跃 UDP 端口', u.activePort ? `${u.activePort} / UDP (Epoch #${u.activeEpoch || 0})` : (u.initialPort ? `${u.initialPort} / UDP (初始)` : '--')],
        ['二跳 443 会合点', u.rendezvousUrl || '--'],
        ['二跳 TLS 校验 / PSK', u.configured ? `${u.pinned ? `SPKI Pinning (${u.pinCount} 个指纹)` : '系统公信 CA'} · ${u.hasPsk ? '已启用 PSK' : '无 PSK'}` : '--'],
        ['二跳最近握手', u.lastHandshake ? formatTime(u.lastHandshake) : '尚未握手'],
        ['二跳累计流量', `↓ ${formatBytes(u.rxBytes)} / ↑ ${formatBytes(u.txBytes)}`],
        ['最近一次二跳 443 取号', lookupStr],
        ['上游 MTU / P2P', `${u.mtu || 1380} 字节 (TCP MSS≤${(u.mtu || 1380) - 40}) · P2P ${u.allowPeerToPeer ? '开启' : '关闭'}`],
        ['L3 NAT 活跃会话', `TCP ${nat.activeTcp || 0} · UDP ${nat.activeUdp || 0} · ICMP ${nat.activeIcmp || 0}`],
        ['L3 NAT 转发统计', `上行 ${nat.upPackets || 0} 包 (${formatBytes(nat.upBytes)}) · 下行 ${nat.downPackets || 0} 包 (${formatBytes(nat.downBytes)}) · MSS钳制 ${nat.mssClamped || 0} · PMTUD ${nat.fragNeededSent || 0}`],
      ];
      if (u.lastError) {
        items.push(['二跳提示 / 错误', u.lastError]);
      }
      $('up-status-grid').innerHTML = items
        .map(([k, v]) => `<div class="kv-item"><div class="kv-k">${escapeHTML(k)}</div><div class="kv-v">${escapeHTML(v)}</div></div>`)
        .join('');
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function loadAll() {
    loadStatus();
    loadPeers();
    loadTLS();
    loadSettings();
    loadLogs();
    loadUpstream();
  }

  function openPairingModal(peerId, peerName, pairing) {
    currentPairingPeerId = peerId;
    $('pairing-title').textContent = `设备配对码：${peerName}`;
    $('pairing-qr').src = pairing.qrDataUrl;
    $('pairing-uri').value = pairing.uri;
    $('pairing-modal').classList.remove('hidden');
  }

  // Navigation tabs
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const tab = btn.dataset.tab;
      $(`tab-${tab}`).classList.add('active');
      if (tab === 'logs' || tab === 'settings') loadLogs();
      if (tab === 'tls') loadTLS();
      if (tab === 'upstream') loadUpstream();
    });
  });

  // Auth handlers
  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('login-error');
    errEl.classList.add('hidden');
    try {
      await api('/api/login', { method: 'POST', json: { token: $('login-token').value.trim() } });
      $('login-token').value = '';
      showApp();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });

  $('logout-btn').addEventListener('click', async () => {
    await api('/api/logout', { method: 'POST' }).catch(() => {});
    showLogin();
  });

  $('refresh-btn').addEventListener('click', loadAll);
  $('refresh-logs-btn').addEventListener('click', loadLogs);

  $('force-rotate-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/rotate', { method: 'POST' });
      showToast(`已热切换 UDP 端口：${res.oldPort} -> ${res.newPort} (Epoch #${res.epoch})`);
      loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('ensure-netnat-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/netnat/ensure', { method: 'POST' });
      showToast(`NetNat 检查完成：${res.message}`);
      loadStatus();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Peers handlers
  $('add-peer-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const name = $('peer-name-input').value.trim();
      const usePsk = $('peer-psk-check').checked;
      const res = await api('/api/peers', { method: 'POST', json: { name, usePsk } });
      $('peer-name-input').value = '';
      loadPeers();
      loadStatus();
      if (res.pairing) {
        openPairingModal(res.peer.id, res.peer.name, res.pairing);
      } else if (res.pairingError) {
        showToast(`设备 ${res.peer.name} 已创建；但${res.pairingError}`, true);
      } else {
        showToast(`设备 ${res.peer.name} 已创建`);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('peers-tbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    const id = btn.dataset.id;
    try {
      if (act === 'pairing') {
        const res = await api(`/api/peers/${encodeURIComponent(id)}/pairing`, { method: 'POST', json: {} });
        openPairingModal(id, res.payload.n, res);
      } else if (act === 'toggle') {
        await api(`/api/peers/${encodeURIComponent(id)}/toggle`, { method: 'POST', json: {} });
        showToast('设备状态已更新');
        loadPeers();
        loadStatus();
      } else if (act === 'rotate-keys') {
        const res = await api(`/api/peers/${encodeURIComponent(id)}/rotate-keys`, { method: 'POST', json: {} });
        showToast(`设备 ${res.peer.name} 密钥已重签，请重新扫码配对`);
        loadPeers();
        if (res.pairing) openPairingModal(res.peer.id, res.peer.name, res.pairing);
      } else if (act === 'delete') {
        if (!window.confirm(`确定删除设备 "${btn.dataset.name}"？`)) return;
        await api(`/api/peers/${encodeURIComponent(id)}`, { method: 'DELETE' });
        showToast('设备已删除');
        loadPeers();
        loadStatus();
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Pairing modal handlers
  $('pairing-close').addEventListener('click', () => {
    $('pairing-modal').classList.add('hidden');
  });

  $('pairing-copy-btn').addEventListener('click', async () => {
    const text = $('pairing-uri').value;
    try {
      await navigator.clipboard.writeText(text);
      showToast('配对字符串已复制到剪贴板');
    } catch (_) {
      $('pairing-uri').select();
      document.execCommand('copy');
      showToast('配对字符串已复制');
    }
  });

  $('pairing-hide-key-btn').addEventListener('click', async () => {
    if (!currentPairingPeerId) return;
    try {
      await api(`/api/peers/${encodeURIComponent(currentPairingPeerId)}/hide-key`, { method: 'POST' });
      $('pairing-modal').classList.add('hidden');
      showToast('已从服务端擦除该设备私钥');
      loadPeers();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // TLS handlers
  $('tls-self-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const raw = $('tls-self-hosts').value;
    const hosts = raw.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    try {
      await api('/api/tls/selfsigned', { method: 'POST', json: { hosts } });
      showToast('已热切换为自签证书');
      loadTLS();
      loadStatus();
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('tls-pem-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const certFile = $('tls-pem-cert-file').files[0];
      const keyFile = $('tls-pem-key-file').files[0];
      if (certFile && keyFile) {
        const fd = new FormData();
        fd.append('cert', certFile);
        fd.append('key', keyFile);
        await api('/api/tls/import-pem', { method: 'POST', body: fd });
      } else {
        await api('/api/tls/import-pem', {
          method: 'POST',
          json: {
            certPem: $('tls-pem-cert-text').value,
            keyPem: $('tls-pem-key-text').value,
          },
        });
      }
      showToast('已热启用导入的 PEM 证书');
      loadTLS();
      loadStatus();
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('tls-pfx-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pfxFile = $('tls-pfx-file').files[0];
    if (!pfxFile) {
      showToast('请先选择 .pfx / .p12 文件', true);
      return;
    }
    try {
      const fd = new FormData();
      fd.append('pfx', pfxFile);
      fd.append('password', $('tls-pfx-pass').value);
      await api('/api/tls/import-pfx', { method: 'POST', body: fd });
      showToast('已热启用导入的 PFX 证书');
      loadTLS();
      loadStatus();
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('tls-acme-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/tls/acme', {
        method: 'POST',
        json: {
          domain: $('tls-acme-domain').value.trim(),
          email: $('tls-acme-email').value.trim(),
          httpChallengeAddr: $('tls-acme-http-addr').value.trim(),
        },
      });
      showToast('已热切换为自动 ACME 模式');
      loadTLS();
      loadStatus();
      loadSettings();
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Settings handler
  $('settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const blockedPorts = $('set-blocked-ports').value
      .split(/[\s,;]+/)
      .map((s) => Number.parseInt(s.trim(), 10))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    const dns = $('set-dns').value
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      await api('/api/settings', {
        method: 'POST',
        json: {
          publicEndpoint: $('set-endpoint').value.trim(),
          rendezvousPublicUrl: $('set-rv-url').value.trim(),
          rendezvousListenAddr: $('set-rv-listen').value.trim(),
          rendezvousSni: $('set-rv-sni').value.trim(),
          httpChallengeAddr: $('set-http01').value.trim(),
          portPoolStart: Number.parseInt($('set-pool-start').value, 10),
          portPoolEnd: Number.parseInt($('set-pool-end').value, 10),
          blockedPorts,
          rotationCooldownSec: Number.parseInt($('set-rot-cd').value, 10),
          perPeerCooldownSec: Number.parseInt($('set-peer-cd').value, 10),
          badPortTtlSec: Number.parseInt($('set-bad-ttl').value, 10),
          activeGateSec: Number.parseInt($('set-gate-sec').value, 10),
          activeGateEnabled: $('set-gate-enabled').checked,
          defaultRouteMode: $('set-route-mode').value,
          defaultTransportMode: $('set-default-transport').value,
          obfsEnabled: $('set-obfs-enabled').checked,
          allowLegacyRaw: $('set-allow-legacy-raw').checked,
          tlsBridgeEnabled: $('set-tls-bridge').checked,
          obfsJunk: Number.parseInt($('set-obfs-junk').value, 10) || 0,
          obfsPad: Number.parseInt($('set-obfs-pad').value, 10) || 0,
          regenerateObfsKey: $('set-regen-obfs-key').checked,
          dns,
          pageTemplate: $('set-page-template').value,
          newAdminToken: $('set-new-token').value.trim(),
        },
      });
      $('set-new-token').value = '';
      $('set-regen-obfs-key').checked = false;
      showToast('服务端配置已保存并应用');
      loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Upstream / Dual-hop handlers
  $('up-import-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const uri = $('up-uri-input').value.trim();
      const enable = $('up-import-enable').checked;
      const mtu = Number.parseInt($('up-import-mtu').value, 10) || 1380;
      const allowPeerToPeer = $('up-import-p2p').checked;
      await api('/api/upstream/import', {
        method: 'POST',
        json: { uri, enable, mtu, allowPeerToPeer },
      });
      $('up-uri-input').value = '';
      showToast(enable ? '二跳配对码已导入并热切换为二跳级联模式' : '二跳配对码已保存（暂未启用）');
      loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('up-toggle-btn').addEventListener('click', async () => {
    const nextEnabled = !(latestUpstreamState && latestUpstreamState.enabled);
    try {
      await api('/api/upstream/toggle', { method: 'POST', json: { enabled: nextEnabled } });
      showToast(nextEnabled ? '已热切换为二跳级联模式' : '已热切回单跳直连落地模式');
      loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('up-sync-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/upstream/sync', { method: 'POST', json: {} });
      showToast(`已同步二跳端口 -> UDP ${res.port || '--'} (Epoch #${res.epoch || 0})`);
      loadUpstream();
      loadLogs();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('up-clear-btn').addEventListener('click', async () => {
    if (!window.confirm('确定清除二跳落地机配置并切回单跳直连模式？')) return;
    try {
      await api('/api/upstream', { method: 'DELETE' });
      showToast('已清除二跳配置并恢复直连模式');
      loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('up-settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const mtu = Number.parseInt($('up-set-mtu').value, 10) || 1380;
      const allowPeerToPeer = $('up-set-p2p').checked;
      await api('/api/upstream/settings', {
        method: 'POST',
        json: { mtu, allowPeerToPeer },
      });
      showToast('二跳转发参数已热更新');
      loadUpstream();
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
