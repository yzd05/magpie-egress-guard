(() => {
  const statusEl = document.getElementById('status');
  const retryBtn = document.getElementById('retry');
  let pendingAction = null;
  let navigated = false;

  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  retryBtn.addEventListener('click', () => location.reload());

  window.magpie?.onAction?.((event) => {
    if (event?.id === 'open-provider' && event.provider?.id) {
      pendingAction = { id: event.id, providerId: String(event.provider.id).slice(0, 120) };
    }
  });

  function navigateTo(baseHref, theme) {
    if (navigated) return;
    navigated = true;
    const url = new URL(baseHref);
    url.searchParams.set('theme', theme?.dark ? 'dark' : 'light');
    const hashParams = new URLSearchParams();
    if (theme?.tokens) hashParams.set('theme', JSON.stringify(theme.tokens));
    if (pendingAction) hashParams.set('action', JSON.stringify(pendingAction));
    const hashStr = hashParams.toString();
    if (hashStr) url.hash = hashStr;
    location.replace(url.href);
  }

  (async () => {
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        if (!window.magpie) {
          navigateTo('http://127.0.0.1:35680/', { dark: false });
          return;
        }
        const theme = await Promise.race([
          window.magpie.ready,
          pause(3500).then(() => {
            throw new Error('Magpie 桥接尚未响应');
          }),
        ]);
        const options = await window.magpie.options.get();
        const configured = Number(options?.port);
        const port = Number.isInteger(configured) && configured >= 1024 && configured <= 65535 ? configured : 35680;
        const serviceBase = window.magpie.service || `http://127.0.0.1:${port}/`;
        await pause(120);
        navigateTo(serviceBase, theme);
        return;
      } catch (error) {
        if (attempt === 3) {
          statusEl.textContent = `${error instanceof Error ? error.message : '连接失败'}，尝试直接进入工作台…`;
          retryBtn.hidden = false;
          navigateTo('http://127.0.0.1:35680/', { dark: false });
          return;
        }
        statusEl.textContent = `正在重连本地服务（第 ${attempt} 次）…`;
        await pause(700 * attempt);
      }
    }
  })();
})();
