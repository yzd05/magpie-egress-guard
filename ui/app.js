(() => {
  let token = document.querySelector('meta[name="guard-session"]')?.content || '';
  let tokenRefreshPromise = null;
  const banner = document.getElementById('banner');
  const taskBar = document.getElementById('task-bar');
  const taskText = document.getElementById('task-text');
  const taskFill = document.getElementById('task-fill');
  const enginePill = document.getElementById('engine-pill');
  const collisionPill = document.getElementById('collision-pill');
  const degradePill = document.getElementById('degrade-pill');

  let snapshot = null;
  let selectedProvider = '';
  let pollTimer = null;
  let syncTimer = null;
  let lastRevision = 0;
  let lastMagpieStamp = '';
  let settingsDirty = false;

  function applyThemeTokens(tokens) {
    if (!tokens || typeof tokens !== 'object') return;
    const root = document.documentElement;
    for (const key of ['bg', 'fg', 'card', 'muted', 'line', 'accent', 'accent-soft', 'accent-fg', 'red', 'green']) {
      const val = tokens[key];
      if (typeof val === 'string' && CSS.supports('color', val)) {
        root.style.setProperty(`--magpie-${key}`, val);
      }
    }
    if (typeof tokens.font === 'string' && CSS.supports('font-family', tokens.font)) {
      root.style.setProperty('--magpie-font', tokens.font);
    }
  }

  try {
    const hash = new URLSearchParams(location.hash.slice(1));
    const themeRaw = hash.get('theme');
    if (themeRaw) applyThemeTokens(JSON.parse(themeRaw));
    const actionRaw = hash.get('action');
    if (actionRaw) {
      const act = JSON.parse(actionRaw);
      if (act?.providerId) selectedProvider = String(act.providerId).toLowerCase();
    }
  } catch {
  }

  addEventListener('message', (event) => {
    if (parent === window || event.source !== parent || event.data?.magpie !== 1) return;
    if (event.data.event === 'theme') {
      document.documentElement.dataset.theme = event.data.data?.dark ? 'dark' : 'light';
      applyThemeTokens(event.data.data?.tokens);
    }
  });

  function showBanner(message, isError = false) {
    if (!message) {
      banner.hidden = true;
      return;
    }
    banner.textContent = message;
    banner.className = isError ? 'banner error' : 'banner';
    banner.hidden = false;
  }

  async function refreshSessionToken() {
    if (tokenRefreshPromise) return tokenRefreshPromise;
    tokenRefreshPromise = (async () => {
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const res = await fetch(`/?_ts=${Date.now()}`, { cache: 'no-store' });
          if (res.ok) {
            const html = await res.text();
            const match = /<meta\s+name="guard-session"\s+content="([^"]+)"/i.exec(html);
            if (match && match[1]) {
              token = match[1];
              const meta = document.querySelector('meta[name="guard-session"]');
              if (meta) meta.content = token;
              return true;
            }
          }
        } catch {
        }
        await new Promise((resolve) => setTimeout(resolve, 350 * (attempt + 1)));
      }
      return false;
    })().finally(() => {
      tokenRefreshPromise = null;
    });
    return tokenRefreshPromise;
  }

  async function apiFetch(pathname, payload, retried = false) {
    let res;
    try {
      res = await fetch(pathname, {
        method: payload === undefined ? 'GET' : 'POST',
        cache: 'no-store',
        headers: {
          'X-Guard-Session': token,
          'Content-Type': 'application/json',
        },
        ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
      });
    } catch (error) {
      if (!retried && await refreshSessionToken()) {
        return apiFetch(pathname, payload, true);
      }
      throw error;
    }
    const data = await res.json().catch(() => ({}));
    if (res.status === 403 && !retried && (data.code === 'INVALID_SESSION' || /会话令牌/.test(data.error || ''))) {
      if (await refreshSessionToken()) {
        return apiFetch(pathname, payload, true);
      }
    }
    if (!res.ok) {
      throw new Error(data.error || `请求失败 (HTTP ${res.status})`);
    }
    return data;
  }

  function formatTime(ts) {
    if (!ts) return '-';
    return new Date(ts).toLocaleString('zh-CN', { hour12: false });
  }

  function statusLabel(status) {
    const map = {
      healthy: '健康',
      degraded: '降级重试中',
      circuit_open: 'L3 熔断（不回退全局）',
      collision: 'IP 碰撞告警',
    };
    return map[status] || status || '未绑定';
  }

  function degradeLabel(status) {
    const map = {
      normal: '未降智',
      degraded: '疑似降智',
      auth_error: '登录异常',
      rate_limited: '冷却/限流',
      error: '降智检测失败',
      skipped: '已跳过',
    };
    return map[status] || status || '';
  }

  function fingerprintLabel(status) {
    const map = {
      matched: '指纹吻合',
      mismatch: '指纹异常',
      uncertain: '指纹未定论',
      auth_error: '指纹认证异常',
      rate_limited: '指纹冷却/限流',
      error: '指纹复核失败',
    };
    return map[status] || status || '';
  }

  function renderHeader() {
    if (!snapshot) return;
    const m = snapshot.mihomo;
    if (m.running) {
      enginePill.textContent = `Mihomo 运行中 · PID ${m.pid || '-'} · :${m.controllerPort}`;
      enginePill.className = 'pill ok';
    } else if (m.issue) {
      enginePill.textContent = 'Mihomo 异常';
      enginePill.className = 'pill danger';
    } else if (m.binary) {
      enginePill.textContent = `Mihomo 就绪 (${m.binarySource})`;
      enginePill.className = 'pill';
    } else {
      enginePill.textContent = '未检测到 Mihomo';
      enginePill.className = 'pill warn';
    }

    const collisionCount = Object.keys(snapshot.collisions || {}).length;
    collisionPill.hidden = collisionCount === 0;
    if (collisionCount > 0) {
      collisionPill.textContent = `检测到 ${collisionCount} 组 IP 碰撞`;
    }

    const degradedCount = snapshot.degradeSummary?.degradedCount || 0;
    degradePill.hidden = degradedCount === 0;
    if (degradedCount > 0) {
      degradePill.textContent = `检测到 ${degradedCount} 个账号疑似降智`;
    }

    if (snapshot.task) {
      taskBar.hidden = false;
      const t = snapshot.task;
      const pct = t.total > 0 ? Math.min(100, Math.round((t.done / t.total) * 100)) : 25;
      taskText.textContent = t.total > 0
        ? `${t.name}：${t.done}/${t.total} ${t.currentNode ? `(${t.currentNode})` : ''}`
        : `${t.name}…`;
      taskFill.style.width = `${pct}%`;
      if (!pollTimer) {
        pollTimer = setInterval(() => void refreshSnapshot(true), 1200);
      }
    } else {
      taskBar.hidden = true;
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    }
  }

  function renderAccounts() {
    const select = document.getElementById('provider-filter');
    const alertsBox = document.getElementById('provider-alerts');
    const listBox = document.getElementById('accounts-list');
    const summaryEl = document.getElementById('accounts-summary');
    const providers = snapshot?.providers || [];

    if (!selectedProvider || !providers.some((p) => p.id === selectedProvider)) {
      const codex = providers.find((p) => p.id === 'codex');
      selectedProvider = codex ? codex.id : (providers[0]?.id || '');
    }

    select.replaceChildren(...providers.map((p) => {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `${p.name} (${p.id}) · ${p.accounts.length} 账号`;
      opt.selected = p.id === selectedProvider;
      return opt;
    }));

    const current = providers.find((p) => p.id === selectedProvider);
    const degradeAllBtn = document.getElementById('btn-degrade-all');
    if (degradeAllBtn) degradeAllBtn.hidden = current?.id !== 'codex';
    alertsBox.replaceChildren();
    listBox.replaceChildren();

    if (!current) {
      summaryEl.textContent = '未检测到已登录的 Magpie 账号';
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = `在 Magpie 数据目录 (${snapshot?.magpieDir || ''}) 中未找到多账号供应商。`;
      listBox.append(empty);
      return;
    }

    const boundCount = current.accounts.filter((a) => a.binding).length;
    const mismatchCount = current.accounts.filter((a) => a.caseMismatch).length;
    summaryEl.textContent = `已绑定 ${boundCount}/${current.accounts.length} 个独立端口`;

    if (current.switchOnly) {
      const box = document.createElement('div');
      box.className = 'alert-box';
      box.textContent = '提醒：该供应商当前开启了「只切换登录 (SwitchOnly)」，推理流量不会经过 Magpie 网关的 accountProxies。请在 Magpie 中关闭 SwitchOnly 以启用按账号分 IP。';
      alertsBox.append(box);
    }

    if (mismatchCount > 0) {
      const box = document.createElement('div');
      box.className = 'alert-box';
      box.textContent = `检测到 ${mismatchCount} 个账号在 providers.json 中存在大小写不匹配（例如 Team 未转小写），Magpie 底层会忽略这些代理！绑定或一键分配后将自动修正为小写键。`;
      alertsBox.append(box);
    }

    const staleKeys = current.staleProxyKeys || [];
    if (staleKeys.length > 0) {
      const box = document.createElement('div');
      box.className = 'alert-box';
      box.style.display = 'flex';
      box.style.alignItems = 'center';
      box.style.justifyContent = 'space-between';
      box.style.gap = '10px';
      box.style.flexWrap = 'wrap';
      const msg = document.createElement('span');
      msg.textContent = `发现 ${staleKeys.length} 条已在 Magpie 删除但仍残留在 providers.json 的旧代理记录（${staleKeys.map((s) => s.accountKey).join('、')}），已自动隐藏不计入活跃账号。`;
      const pruneBtn = document.createElement('button');
      pruneBtn.type = 'button';
      pruneBtn.textContent = '一键清理残留';
      pruneBtn.addEventListener('click', () => {
        void runAction('/api/providers/prune-stale', { providerId: current.id }, `已从 providers.json 清理 ${staleKeys.length} 条已删账号的旧代理残留`);
      });
      box.append(msg, pruneBtn);
      alertsBox.append(box);
    }

    const oldLocalCount = current.accounts.filter((a) => !a.binding && a.externalLocalProxy).length;
    if (oldLocalCount > 0) {
      const box = document.createElement('div');
      box.className = 'alert-box';
      box.textContent = `当前有 ${oldLocalCount} 个账号仍指向旧的本机代理端口（如 179xx）。如需改由出口卫士统一接管，勾选上方「接管旧本地代理」再点「一键分配未绑定账号」（Magpie 原生 @ssh 代理仍会被安全保留）。`;
      alertsBox.append(box);
    }

    const usableExits = (snapshot.exits?.groups || []).filter((g) => g.grade !== 'BLOCKED');
    const usedIpsAll = new Set();
    for (const prov of providers) {
      for (const acc of prov.accounts) {
        if (acc.binding?.exitIp) usedIpsAll.add(acc.binding.exitIp);
      }
    }

    for (const acc of current.accounts) {
      const b = acc.binding;
      const d = acc.degrade;
      const fp = acc.fingerprint;
      const card = document.createElement('div');
      card.className = `account-card${acc.colliding || b?.status === 'circuit_open' || acc.caseMismatch || d?.status === 'degraded' || fp?.status === 'mismatch' ? ' alert-border' : ''}`;

      const top = document.createElement('div');
      top.className = 'account-top';

      const title = document.createElement('div');
      title.className = 'account-title';
      const nameSpan = document.createElement('span');
      nameSpan.textContent = acc.alias ? `${acc.alias} (${acc.label})` : acc.label;
      title.append(nameSpan);

      if (acc.isLive) {
        const livePill = document.createElement('span');
        livePill.className = 'pill ok';
        livePill.textContent = '首选';
        title.append(livePill);
      }
      if (acc.on === true) {
        const onPill = document.createElement('span');
        onPill.className = 'pill ok';
        onPill.textContent = '已勾选';
        title.append(onPill);
      } else if (acc.on === false) {
        const offPill = document.createElement('span');
        offPill.className = 'pill';
        offPill.textContent = '未勾选';
        title.append(offPill);
      }
      if (acc.plan) {
        const planPill = document.createElement('span');
        planPill.className = 'pill';
        planPill.textContent = acc.plan;
        title.append(planPill);
      }
      if (acc.caseMismatch) {
        const misPill = document.createElement('span');
        misPill.className = 'pill danger';
        misPill.textContent = '大小写失效键';
        title.append(misPill);
      }
      if (acc.externalProxy) {
        const extPill = document.createElement('span');
        extPill.className = 'pill warn';
        extPill.textContent = `外部代理：${acc.currentProxy}`;
        title.append(extPill);
      }
      if (acc.lapsed) {
        const lapPill = document.createElement('span');
        lapPill.className = 'pill danger';
        lapPill.textContent = '登录失效';
        title.append(lapPill);
      }
      if (acc.offUntil) {
        const offPill = document.createElement('span');
        offPill.className = 'pill warn';
        offPill.textContent = `冷却至 ${formatTime(Date.parse(acc.offUntil))}`;
        title.append(offPill);
      }

      const rightPills = document.createElement('div');
      rightPills.className = 'toolbar-left';
      if (b) {
        const gradePill = document.createElement('span');
        gradePill.className = `pill grade-${b.grade || 'B'}`;
        gradePill.textContent = `${b.grade || '-'} · ${b.verdictLabel || ''}`;
        rightPills.append(gradePill);

        const stPill = document.createElement('span');
        stPill.className = `pill ${b.status === 'healthy' ? 'ok' : b.status === 'degraded' ? 'warn' : 'danger'}`;
        stPill.textContent = acc.colliding ? 'IP 碰撞' : statusLabel(b.status);
        rightPills.append(stPill);

        if (current.id === 'codex' && d && d.status && d.status !== 'skipped') {
          const dgPill = document.createElement('span');
          dgPill.className = `pill ${d.status === 'normal' ? 'ok' : d.status === 'rate_limited' || d.status === 'error' ? 'warn' : 'danger'}`;
          dgPill.textContent = degradeLabel(d.status);
          dgPill.title = `${d.reason || ''}${d.checkedAt ? ` (${formatTime(d.checkedAt)})` : ''}`;
          rightPills.append(dgPill);
        }

        if (current.id === 'codex' && fp && fp.status) {
          const fpPill = document.createElement('span');
          fpPill.className = `pill ${fp.status === 'matched' ? 'ok' : fp.status === 'mismatch' || fp.status === 'auth_error' ? 'danger' : 'warn'}`;
          fpPill.textContent = fingerprintLabel(fp.status);
          fpPill.title = `${fp.reason || ''}${fp.checkedAt ? ` (${formatTime(fp.checkedAt)})` : ''}`;
          rightPills.append(fpPill);
        }
      } else {
        const unbPill = document.createElement('span');
        unbPill.className = 'pill';
        unbPill.textContent = '未分配独立端口';
        rightPills.append(unbPill);
      }

      top.append(title, rightPills);
      card.append(top);

      const meta = document.createElement('div');
      meta.className = 'account-meta';
      if (b) {
        const hostingTag = b.hosting === true ? '机房 ASN' : b.hosting === false ? '家宽/ISP' : 'ASN未知';
        const excTag = b.exclusive ? '独享' : '共享';
        meta.innerHTML = '';
        const parts = [
          `本地端口: socks5://127.0.0.1:${b.port}`,
          `真实出口 IP: ${b.exitIp} (${b.pinnedCountry || '?'} ${b.city || ''})`,
          `属性: ${excTag} · ${hostingTag}${b.isp ? ` · ${b.isp}` : ''}`,
          `当前线路: ${b.activeNode}`,
        ];
        if (b.lastFailover) parts.push(`最近切换: ${b.lastFailover}`);
        if (current.id === 'codex' && d && d.checkedAt) {
          parts.push(`降智检测: ${degradeLabel(d.status)} · ${d.reason || d.model || ''} (${formatTime(d.checkedAt)})`);
        }
        if (current.id === 'codex' && fp && fp.checkedAt) {
          const topSummary = Array.isArray(fp.topCandidates) && fp.topCandidates.length > 0
            ? ` · Top3: ${fp.topCandidates.slice(0, 3).map((c) => `${c.displayName}${typeof c.probability === 'number' ? ` ${(c.probability * 100).toFixed(1)}%` : ''}`).join(' / ')}`
            : '';
          parts.push(`手动指纹复核: ${fingerprintLabel(fp.status)} · ${fp.reason || ''}${topSummary} (${formatTime(fp.checkedAt)})`);
        }
        for (const text of parts) {
          const span = document.createElement('span');
          span.className = text.startsWith('本地端口') || text.startsWith('真实出口') ? 'mono' : '';
          span.textContent = text;
          meta.append(span);
        }
      } else {
        meta.textContent = acc.currentProxy
          ? `当前 Magpie 代理：${acc.currentProxy}`
          : '当前无独立代理（将跟随供应商或全局代理）';
      }
      card.append(meta);

      const controls = document.createElement('div');
      controls.className = 'account-controls';

      const exitSelect = document.createElement('select');
      const defOpt = document.createElement('option');
      defOpt.value = '';
      defOpt.textContent = b ? '改绑其他未占用出口组…' : '选择出口组绑定（或留空自动选优）…';
      exitSelect.append(defOpt);
      for (const g of usableExits) {
        if (usedIpsAll.has(g.exitIp) && g.exitIp !== b?.exitIp) continue;
        const opt = document.createElement('option');
        opt.value = g.exitIp;
        const tag = `${g.exclusive ? '独享' : '共享'}/${g.hosting === true ? '机房' : g.hosting === false ? '家宽' : '未知'}`;
        opt.textContent = `[${g.grade}] ${g.country} ${g.exitIp} (${tag} · ${g.ingresses.length}入口 · ${g.totalMs ?? '?'}ms)`;
        exitSelect.append(opt);
      }

      const bindBtn = document.createElement('button');
      bindBtn.textContent = b ? '绑定所选出口' : '绑定出口';
      bindBtn.className = b ? '' : 'primary';
      bindBtn.addEventListener('click', () => {
        void runAction('/api/bind', {
          providerId: current.id,
          accountKey: acc.accountKey,
          exitIp: exitSelect.value,
        }, `已为 ${acc.label} 绑定独立出口`);
      });

      controls.append(exitSelect, bindBtn);

      if (b && Array.isArray(b.backupNodes) && b.backupNodes.length > 0) {
        const ingressSelect = document.createElement('select');
        const headOpt = document.createElement('option');
        headOpt.value = '';
        headOpt.textContent = `同 IP 备用入口 (${b.backupNodes.length})…`;
        ingressSelect.append(headOpt);
        for (const alt of b.backupNodes) {
          const opt = document.createElement('option');
          opt.value = alt;
          opt.textContent = alt;
          ingressSelect.append(opt);
        }
        const switchBtn = document.createElement('button');
        switchBtn.textContent = '同 IP 换入口';
        switchBtn.addEventListener('click', () => {
          if (!ingressSelect.value) {
            showBanner('请先在下拉框中选择一个同 IP 备用入口。', true);
            return;
          }
          void runAction('/api/switch-ingress', {
            providerId: current.id,
            accountKey: acc.accountKey,
            nodeName: ingressSelect.value,
          }, `已同 IP 热切入口至 ${ingressSelect.value}`);
        });
        controls.append(ingressSelect, switchBtn);
      }

      if (b) {
        const browserBtn = document.createElement('button');
        browserBtn.textContent = '同 IP 隔离浏览器登录';
        browserBtn.addEventListener('click', () => {
          void runAction('/api/browser/open', {
            providerId: current.id,
            accountKey: acc.accountKey,
          }, `已通过端口 :${b.port} 启动隔离浏览器`);
        });

        const checkBtn = document.createElement('button');
        checkBtn.textContent = '测此出口';
        checkBtn.addEventListener('click', () => {
          void runAction('/api/check', {
            providerId: current.id,
            accountKey: acc.accountKey,
          }, `已完成 ${acc.label} 出口巡检`);
        });

        controls.append(browserBtn, checkBtn);

        if (current.id === 'codex') {
          const degradeBtn = document.createElement('button');
          degradeBtn.textContent = '测降智';
          degradeBtn.addEventListener('click', () => {
            void runAction('/api/degrade-check', {
              accountKey: acc.accountKey,
            }, `已完成 ${acc.label} 降智检测`);
          });

          const fpBtn = document.createElement('button');
          fpBtn.textContent = '指纹复核';
          fpBtn.title = '手动执行 3 轮本地 Dubias 深度数字指纹复核（不自动定时运行，消耗约数千 tokens）';
          fpBtn.addEventListener('click', () => {
            void runAction('/api/fingerprint-check', {
              accountKey: acc.accountKey,
              effort: 'low',
            }, `已完成 ${acc.label} 本地深度指纹复核`);
          });

          controls.append(degradeBtn, fpBtn);
        }

        const unbindBtn = document.createElement('button');
        unbindBtn.textContent = '解绑';
        unbindBtn.className = 'danger-btn';
        unbindBtn.addEventListener('click', () => {
          void runAction('/api/unbind', {
            providerId: current.id,
            accountKey: acc.accountKey,
          }, `已解绑 ${acc.label} 并恢复原代理配置`);
        });

        controls.append(unbindBtn);
      }

      card.append(controls);
      listBox.append(card);
    }
  }

  function renderExitsAndSources() {
    const sourcesBox = document.getElementById('sources-list');
    const dialerSelect = document.getElementById('src-dialer');
    const exitsBox = document.getElementById('exits-list');
    const exitsSummary = document.getElementById('exits-summary');
    const showBlocked = document.getElementById('toggle-show-blocked').checked;

    const sources = snapshot?.sources || [];
    sourcesBox.replaceChildren();
    if (sources.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = '尚未导入任何订阅或 VPS 节点来源。';
      sourcesBox.append(empty);
    } else {
      for (const s of sources) {
        const row = document.createElement('div');
        row.className = 'source-item';

        const left = document.createElement('div');
        const title = document.createElement('div');
        title.innerHTML = '';
        const strong = document.createElement('strong');
        strong.textContent = s.name;
        title.append(strong);
        const badge = document.createElement('span');
        badge.className = `pill ${s.exclusive ? 'ok' : ''}`;
        badge.style.marginLeft = '6px';
        badge.textContent = s.exclusive ? '独享' : '共享';
        title.append(badge);
        left.append(title);

        const sub = document.createElement('div');
        sub.className = 'muted small';
        sub.textContent = `${s.kind} · ${s.nodeCount} 有效节点${s.filteredCount ? `（已过滤 ${s.filteredCount} 条假/无效节点）` : ''}${s.dialerProxy ? ` · 中转: ${s.dialerProxy}` : ''}${s.error ? ` · 错误: ${s.error}` : ''}`;
        left.append(sub);

        const actions = document.createElement('div');
        actions.className = 'toolbar-left';
        if (s.hasUrl) {
          const refBtn = document.createElement('button');
          refBtn.textContent = '刷新订阅';
          refBtn.addEventListener('click', () => void runAction('/api/sources/refresh', { id: s.id }, `已刷新来源「${s.name}」`));
          actions.append(refBtn);
        }
        const probeBtn = document.createElement('button');
        probeBtn.textContent = '探测此源';
        probeBtn.addEventListener('click', () => void runAction('/api/probe', { sourceId: s.id }, `已完成来源「${s.name}」的 OpenAI 纯净度探测`));
        actions.append(probeBtn);

        const delBtn = document.createElement('button');
        delBtn.textContent = '移除';
        delBtn.className = 'danger-btn';
        delBtn.addEventListener('click', () => void runAction('/api/sources/remove', { id: s.id }, `已移除来源「${s.name}」`));
        actions.append(delBtn);

        row.append(left, actions);
        sourcesBox.append(row);
      }
    }

    const prevDialer = dialerSelect.value;
    const allIngressNames = [];
    for (const g of snapshot?.exits?.groups || []) {
      for (const ing of g.ingresses || []) {
        if (!allIngressNames.includes(ing.name)) allIngressNames.push(ing.name);
      }
    }
    dialerSelect.replaceChildren();
    const noneOpt = document.createElement('option');
    noneOpt.value = '';
    noneOpt.textContent = '不设置（直连该节点）';
    dialerSelect.append(noneOpt);
    for (const name of allIngressNames) {
      const opt = document.createElement('option');
      opt.value = name;
      opt.textContent = name;
      if (name === prevDialer) opt.selected = true;
      dialerSelect.append(opt);
    }

    const groups = snapshot?.exits?.groups || [];
    const usableCount = groups.filter((g) => g.grade !== 'BLOCKED').length;
    const blockedCount = groups.length - usableCount;
    const unreachableCount = snapshot?.exits?.unreachable?.length || 0;
    exitsSummary.textContent = `共 ${groups.length} 个独立公网 IP（可用 ${usableCount} · 受限/拒绝 ${blockedCount} · 不可达节点 ${unreachableCount}）`;

    const ownerByIp = new Map();
    for (const p of snapshot?.providers || []) {
      for (const a of p.accounts || []) {
        if (a.binding?.exitIp) ownerByIp.set(a.binding.exitIp, `${p.id}/${a.label} (:${a.binding.port})`);
      }
    }

    const filtered = showBlocked ? groups : groups.filter((g) => g.grade !== 'BLOCKED');
    exitsBox.replaceChildren();

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = groups.length === 0
        ? '暂无探测结果，请导入节点后点击「执行 OpenAI 纯净度探测」。'
        : '所有已探测出口均被标记为受限/不可用，可勾选「显示受限/不可用出口」查看详情。';
      exitsBox.append(empty);
      return;
    }

    const table = document.createElement('table');
    table.innerHTML = '<thead><tr><th>评级</th><th>真实出口 IP / 地区</th><th>ASN / 类型</th><th>OpenAI 探测</th><th>折叠入口线路（同 IP 容灾）</th><th>占用状态</th></tr></thead>';
    const tbody = document.createElement('tbody');

    for (const g of filtered) {
      const tr = document.createElement('tr');

      const tdGrade = document.createElement('td');
      const gPill = document.createElement('span');
      gPill.className = `pill grade-${g.grade}`;
      gPill.textContent = `${g.grade} (${g.score})`;
      tdGrade.append(gPill);
      const vSub = document.createElement('div');
      vSub.className = 'muted small';
      vSub.textContent = g.verdictLabel || '';
      tdGrade.append(vSub);

      const tdIp = document.createElement('td');
      const ipDiv = document.createElement('div');
      ipDiv.className = 'mono';
      ipDiv.textContent = g.exitIp;
      const locDiv = document.createElement('div');
      locDiv.className = 'muted small';
      locDiv.textContent = `${g.country || '?'} ${g.city || ''} · ${g.subnet24 || ''}`;
      tdIp.append(ipDiv, locDiv);

      const tdAsn = document.createElement('td');
      const tagRow = document.createElement('div');
      tagRow.textContent = `${g.exclusive ? '独享' : '共享'} · ${g.hosting === true ? '机房 ASN' : g.hosting === false ? '家宽 / ISP' : 'ASN 未识别'}`;
      const ispRow = document.createElement('div');
      ispRow.className = 'muted small';
      ispRow.textContent = [g.isp, g.asn].filter(Boolean).join(' · ') || '-';
      tdAsn.append(tagRow, ispRow);

      const tdProbe = document.createElement('td');
      tdProbe.textContent = `Auth:${g.openaiAuthOk ? 'OK' : 'FAIL'} · CF:${g.cfChallenge ? '验证' : '直通'} · ${g.totalMs ?? '?'}ms`;

      const tdIngresses = document.createElement('td');
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = `${g.bestNode}（共 ${g.ingresses.length} 条入口）`;
      details.append(summary);
      for (const ing of g.ingresses) {
        const line = document.createElement('div');
        line.className = 'muted small';
        line.textContent = `${ing.name} · ${ing.totalMs ?? '?'}ms${ing.dialerProxy ? ` · 中转:${ing.dialerProxy}` : ''}`;
        details.append(line);
      }
      tdIngresses.append(details);

      const tdOwner = document.createElement('td');
      const owner = ownerByIp.get(g.exitIp);
      tdOwner.textContent = owner || '空闲';
      if (owner) tdOwner.className = 'mono';

      tr.append(tdGrade, tdIp, tdAsn, tdProbe, tdIngresses, tdOwner);
      tbody.append(tr);
    }

    table.append(tbody);
    exitsBox.append(table);
  }

  function renderLogs() {
    const eventsBox = document.getElementById('events-list');
    const logsEl = document.getElementById('mihomo-logs');
    const metaEl = document.getElementById('mihomo-meta');

    eventsBox.replaceChildren();
    const events = snapshot?.events || [];
    if (events.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = '暂无审计记录。';
      eventsBox.append(empty);
    } else {
      for (const ev of events) {
        const row = document.createElement('div');
        row.className = 'event-row';
        const head = document.createElement('div');
        const pill = document.createElement('span');
        const cls = /FAIL_CLOSED|COLLISION|DEGRADE_ALERT|DEGRADE_AUTH|FINGERPRINT_MISMATCH/.test(ev.type) ? 'danger' : /FAILOVER|INGRESS/.test(ev.type) ? 'warn' : 'ok';
        pill.className = `pill ${cls}`;
        pill.textContent = ev.type;
        const ts = document.createElement('span');
        ts.className = 'muted small';
        ts.style.marginLeft = '8px';
        ts.textContent = formatTime(ev.at);
        head.append(pill, ts);
        const body = document.createElement('div');
        body.style.marginTop = '4px';
        body.textContent = ev.detail || '';
        row.append(head, body);
        eventsBox.append(row);
      }
    }

    const m = snapshot?.mihomo;
    metaEl.textContent = m?.binary
      ? `内核路径：${m.binary} (${m.binarySource})${m.issue ? ` · 异常：${m.issue}` : ''}`
      : '未找到 Mihomo 可执行文件，请前往「设置」页配置。';
    logsEl.textContent = (m?.logs || []).join('\n') || '（暂无内核输出日志）';
  }

  function renderSettings() {
    if (settingsDirty || !snapshot?.config) return;
    const c = snapshot.config;
    document.getElementById('cfg-mihomo').value = c.mihomoPath || '';
    document.getElementById('cfg-controller-port').value = c.controllerPort;
    document.getElementById('cfg-sub-proxy').value = c.subscriptionProxy || '';
    document.getElementById('cfg-port-start').value = c.portRangeStart;
    document.getElementById('cfg-port-end').value = c.portRangeEnd;
    document.getElementById('cfg-blocked').value = (c.blockedCountries || []).join(',');
    document.getElementById('cfg-managed').value = (c.managedProviders || []).join(',');
    document.getElementById('cfg-interval').value = c.checkIntervalMin;
    document.getElementById('cfg-threshold').value = c.failThreshold;
    document.getElementById('cfg-degrade-interval').value = c.degradeCheckIntervalMin;
    document.getElementById('cfg-degrade-model').value = c.degradeCheckModel || 'gpt-6.3-astra';
    document.getElementById('cfg-browser').value = c.browserPath || '';
    document.getElementById('cfg-auto-bind').checked = Boolean(c.autoBindNewAccounts);
    document.getElementById('cfg-l2').checked = Boolean(c.allowL2SameCountryFailover);
    document.getElementById('cfg-asn').checked = Boolean(c.asnLookupEnabled);

    const candBox = document.getElementById('mihomo-candidates');
    candBox.replaceChildren();
    for (const item of snapshot.mihomo?.candidates || []) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip-btn';
      btn.textContent = `${item.source}: ${item.path}`;
      btn.addEventListener('click', () => {
        document.getElementById('cfg-mihomo').value = item.path;
        settingsDirty = true;
      });
      candBox.append(btn);
    }
  }

  function renderAll() {
    renderHeader();
    renderAccounts();
    renderExitsAndSources();
    renderLogs();
    renderSettings();
  }

  async function refreshSnapshot(silent = false) {
    try {
      snapshot = await apiFetch('/api/snapshot');
      lastRevision = snapshot.syncRevision || lastRevision;
      lastMagpieStamp = snapshot.magpieStamp || lastMagpieStamp;
      renderAll();
      if (!silent) showBanner('');
    } catch (error) {
      showBanner(error instanceof Error ? error.message : '无法读取服务状态。', true);
    }
  }

  async function checkLiveSync() {
    if (document.hidden) return;
    const activeTag = document.activeElement?.tagName;
    if (activeTag === 'SELECT' || activeTag === 'INPUT' || activeTag === 'TEXTAREA') return;
    try {
      const rev = await apiFetch('/api/revision');
      const changed = (rev.revision && rev.revision !== lastRevision)
        || (rev.magpieStamp && rev.magpieStamp !== lastMagpieStamp)
        || Boolean(rev.task) !== Boolean(snapshot?.task);
      if (changed) {
        await refreshSnapshot(true);
      }
    } catch {
    }
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) void checkLiveSync();
  });
  window.addEventListener('focus', () => void checkLiveSync());

  async function runAction(pathname, payload, successMsg) {
    showBanner('正在执行操作…');
    try {
      const res = await apiFetch(pathname, payload);
      if (res.snapshot) {
        snapshot = res.snapshot;
        settingsDirty = false;
        renderAll();
      } else {
        await refreshSnapshot(true);
      }
      showBanner(successMsg || '操作已完成。', false);
    } catch (error) {
      showBanner(error instanceof Error ? error.message : '操作失败。', true);
      await refreshSnapshot(true);
    }
  }

  for (const tabBtn of document.querySelectorAll('.tab')) {
    tabBtn.addEventListener('click', () => {
      const target = tabBtn.dataset.tab;
      for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b === tabBtn);
      for (const panel of document.querySelectorAll('.panel')) {
        panel.hidden = panel.id !== `panel-${target}`;
      }
    });
  }

  document.getElementById('provider-filter').addEventListener('change', (e) => {
    selectedProvider = e.target.value;
    renderAccounts();
  });

  document.getElementById('src-kind').addEventListener('change', (e) => {
    const kind = e.target.value;
    document.getElementById('wrap-src-url').hidden = kind !== 'subscription';
    document.getElementById('wrap-src-file').hidden = kind === 'subscription';
    document.getElementById('wrap-src-text').hidden = kind === 'subscription';
    document.getElementById('src-exclusive').checked = kind === 'manual';
  });

  const srcFile = document.getElementById('src-file');
  document.getElementById('btn-pick-file').addEventListener('click', () => srcFile.click());
  srcFile.addEventListener('change', async () => {
    const file = srcFile.files?.[0];
    if (!file) return;
    document.getElementById('src-file-label').textContent = file.name;
    document.getElementById('src-text').value = await file.text();
    if (!document.getElementById('src-name').value.trim()) {
      document.getElementById('src-name').value = file.name.replace(/\.(ya?ml|txt)$/i, '');
    }
  });

  document.getElementById('btn-add-source').addEventListener('click', () => {
    const kind = document.getElementById('src-kind').value;
    const payload = {
      kind,
      name: document.getElementById('src-name').value.trim(),
      exclusive: document.getElementById('src-exclusive').checked,
      dialerProxy: document.getElementById('src-dialer').value,
      ...(kind === 'subscription'
        ? { url: document.getElementById('src-url').value.trim() }
        : { text: document.getElementById('src-text').value }),
    };
    void runAction('/api/sources/add', payload, '节点来源已保存，建议点击「执行 OpenAI 纯净度探测」验证真实出口 IP。');
  });

  document.getElementById('btn-probe-all').addEventListener('click', () => {
    if (!pollTimer) pollTimer = setInterval(() => void refreshSnapshot(true), 1200);
    void runAction('/api/probe', {}, '已完成全部节点的 OpenAI 纯净度探测与同 IP 折叠。');
  });

  document.getElementById('toggle-show-blocked').addEventListener('change', renderExitsAndSources);
  document.getElementById('btn-refresh').addEventListener('click', () => void refreshSnapshot(false));
  document.getElementById('btn-logs-refresh').addEventListener('click', () => void refreshSnapshot(false));

  document.getElementById('btn-auto-assign').addEventListener('click', () => {
    const takeoverLocalProxies = document.getElementById('toggle-takeover-local').checked;
    void runAction('/api/auto-assign', { providerId: selectedProvider, takeoverLocalProxies }, '已完成未绑定账号的一键独立出口分配。');
  });

  document.getElementById('btn-check-all').addEventListener('click', () => {
    void runAction('/api/check', {}, '已完成全部绑定出口的健康巡检。');
  });

  document.getElementById('btn-degrade-all').addEventListener('click', () => {
    if (!pollTimer) pollTimer = setInterval(() => void refreshSnapshot(true), 1200);
    void runAction('/api/degrade-check', {}, '已完成全部已绑定 Codex 账号的降智检测。');
  });

  document.getElementById('btn-restart-engine').addEventListener('click', () => {
    void runAction('/api/engine/restart', {}, '已重建配置并重启 Mihomo。');
  });

  for (const el of document.querySelectorAll('#panel-settings input')) {
    el.addEventListener('input', () => { settingsDirty = true; });
    el.addEventListener('change', () => { settingsDirty = true; });
  }

  document.getElementById('btn-save-config').addEventListener('click', () => {
    const patch = {
      mihomoPath: document.getElementById('cfg-mihomo').value.trim(),
      controllerPort: Number(document.getElementById('cfg-controller-port').value),
      subscriptionProxy: document.getElementById('cfg-sub-proxy').value.trim(),
      portRangeStart: Number(document.getElementById('cfg-port-start').value),
      portRangeEnd: Number(document.getElementById('cfg-port-end').value),
      blockedCountries: document.getElementById('cfg-blocked').value.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
      managedProviders: document.getElementById('cfg-managed').value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
      checkIntervalMin: Number(document.getElementById('cfg-interval').value),
      failThreshold: Number(document.getElementById('cfg-threshold').value),
      degradeCheckIntervalMin: Number(document.getElementById('cfg-degrade-interval').value),
      degradeCheckModel: document.getElementById('cfg-degrade-model').value.trim() || 'gpt-6.3-astra',
      browserPath: document.getElementById('cfg-browser').value.trim(),
      autoBindNewAccounts: document.getElementById('cfg-auto-bind').checked,
      allowL2SameCountryFailover: document.getElementById('cfg-l2').checked,
      asnLookupEnabled: document.getElementById('cfg-asn').checked,
    };
    void runAction('/api/config', patch, '策略设置已保存。');
  });

  document.getElementById('btn-install-mihomo').addEventListener('click', () => {
    void runAction('/api/mihomo/install', {}, '已下载并通过 SHA-256 校验标准 Mihomo 内核。');
  });

  void refreshSnapshot(true);
  syncTimer = setInterval(() => void checkLiveSync(), 2500);
})();
