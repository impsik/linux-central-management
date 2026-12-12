// Global fetch wrapper:
    // - always send cookies (credentials: 'include')
    // - add CSRF header for state-changing requests
    (function(){
      function getCookie(name) {
        const v = `; ${document.cookie}`;
        const parts = v.split(`; ${name}=`);
        if (parts.length === 2) return parts.pop().split(';').shift();
        return '';
      }

      const origFetch = window.fetch ? window.fetch.bind(window) : null;
      if (!origFetch) return;

      window.fetch = function(input, init) {
        const opts = init ? { ...init } : {};
        const method = String(opts.method || 'GET').toUpperCase();
        const headers = new Headers(opts.headers || {});

        if (!('credentials' in opts)) opts.credentials = 'include';

        if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
          const csrf = getCookie('fleet_csrf');
          if (csrf && !headers.has('X-CSRF-Token')) headers.set('X-CSRF-Token', csrf);
        }

        opts.headers = headers;
        return origFetch(input, opts);
      };
    })();

    function getTheme() {
      return document.documentElement.dataset.theme || 'dark';
    }

    function setTheme(theme) {
      document.documentElement.dataset.theme = theme;
      try { localStorage.setItem('fleet_theme', theme); } catch { }
    }

    function toggleTheme() {
      const next = getTheme() === 'dark' ? 'light' : 'dark';
      setTheme(next);
    }

    function initThemeToggle() {
      const btn = document.getElementById('theme-toggle');
      if (!btn) return;
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        toggleTheme();
      });
    }


// Only transient menus share this behavior. Inline disclosures and dialogs
// keep their own open state when the user interacts with the rest of the page.
window.fleetMenus = (() => {
  let active = null;

  function close() {
    if (!active) return;
    const { trigger, setOpen } = active;
    active = null;
    trigger.setAttribute('aria-expanded', 'false');
    setOpen(false);
  }

  function bind(trigger, panel, setOpen, reposition) {
    const menu = { trigger, panel, setOpen, reposition };
    trigger.addEventListener('click', event => {
      event.preventDefault();
      const wasOpen = active === menu;
      close();
      if (wasOpen) return;
      active = menu;
      trigger.setAttribute('aria-expanded', 'true');
      setOpen(true);
      reposition?.(trigger, panel);
    });
    return () => { if (active === menu) close(); };
  }

  function dismissOutside(event) {
    if (!active || active.trigger.contains(event.target) || active.panel.contains(event.target)) return;
    close();
  }

  // Capture before controls such as Related CVEs stop the row click.
  document.addEventListener('click', dismissOutside, true);
  document.addEventListener('focusin', dismissOutside, true);
  window.addEventListener('keydown', event => {
    if (!active || event.key !== 'Escape' || event.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    const { trigger } = active;
    close();
    trigger.focus({ preventScroll: true });
  }, true);
  // A fixed panel escapes the table's scroll container. Measure it at its
  // natural height before choosing a side, even after a previous short viewport.
  function positionByTrigger(trigger, panel) {
    const rect = trigger.getBoundingClientRect();
    const { clientHeight, clientWidth } = document.documentElement;
    if (rect.bottom <= 0 || rect.top >= clientHeight || rect.right <= 0 || rect.left >= clientWidth) {
      close();
      return;
    }
    const margin = 8;
    const gap = 4;
    const above = Math.max(0, rect.top - gap - margin);
    const below = Math.max(0, clientHeight - rect.bottom - gap - margin);
    panel.style.maxHeight = 'none';
    panel.style.width = Math.min(290, clientWidth - 2 * margin) + 'px';
    const { width, height } = panel.getBoundingClientRect();
    const opensAbove = below < height && above > below;
    const available = opensAbove ? above : below;
    const top = opensAbove ? rect.top - gap - Math.min(height, available) : rect.bottom + gap;
    panel.style.left = Math.max(margin, Math.min(rect.right - width, clientWidth - width - margin)) + 'px';
    panel.style.top = top + 'px';
    panel.style.maxHeight = available + 'px';
  }

  function repositionActive(event) {
    if (!active?.reposition) return;
    if (event.type === 'scroll' && active.panel.contains(event.target)) return;
    active.reposition(active.trigger, active.panel);
  }
  window.addEventListener('resize', repositionActive);
  document.addEventListener('scroll', repositionActive, true);

  function closeWithin(container) {
    if (active && container.contains(active.trigger)) close();
  }

  return { bind, closeWithin, positionByTrigger };
})();
