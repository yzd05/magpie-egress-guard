(() => {
  const portInput = document.getElementById('port');
  const mihomoInput = document.getElementById('mihomo');
  const subProxyInput = document.getElementById('subscriptionProxy');
  const saveBtn = document.getElementById('save');
  const statusEl = document.getElementById('status');

  function stripQuotes(str) {
    const t = String(str ?? '').trim();
    if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
      return t.slice(1, -1).trim();
    }
    return t;
  }

  function setLocked(locked) {
    portInput.disabled = locked;
    mihomoInput.disabled = locked;
    subProxyInput.disabled = locked;
    saveBtn.disabled = locked;
  }

  setLocked(true);

  (async () => {
    await window.magpie.ready;
    const opts = await window.magpie.options.get();
    portInput.value = opts?.port ?? '';
    mihomoInput.value = opts?.mihomo ?? '';
    subProxyInput.value = opts?.subscriptionProxy ?? '';
    setLocked(false);
  })().catch(() => {
    statusEl.textContent = '无法读取插件设置，请重新打开设置面板。';
  });

  saveBtn.addEventListener('click', async () => {
    const rawPort = portInput.value.trim();
    const portNum = Number(rawPort);
    if (rawPort && (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535)) {
      statusEl.textContent = '页面服务端口须为 1024 至 65535 的整数。';
      portInput.focus();
      return;
    }
    const subProxy = subProxyInput.value.trim();
    if (subProxy) {
      try {
        const parsed = new URL(subProxy);
        if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(parsed.protocol)) {
          throw new Error('bad protocol');
        }
      } catch {
        statusEl.textContent = '订阅下载代理格式无效（需 http://、https:// 或 socks5://）。';
        subProxyInput.focus();
        return;
      }
    }
    setLocked(true);
    try {
      const next = { ...(await window.magpie.options.get()) };
      const mihomo = stripQuotes(mihomoInput.value);
      if (rawPort) next.port = portNum; else delete next.port;
      if (mihomo) next.mihomo = mihomo; else delete next.mihomo;
      if (subProxy) next.subscriptionProxy = subProxy; else delete next.subscriptionProxy;
      await window.magpie.options.set(next);
      mihomoInput.value = mihomo;
      statusEl.textContent = '已保存设置。';
    } catch {
      statusEl.textContent = '保存失败，请重试。';
    } finally {
      setLocked(false);
    }
  });
})();
