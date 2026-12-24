/* rmod-console UI Runtime (theme, sidebar, Top-Layer toasts, dialog fallback, fetch JSON, live zones) */
(function () {
  window.toggleTheme = function () {
    var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', cur);
    localStorage.setItem('theme', cur);
  };

  window.toggleSidebar = function () {
    var collapsed = document.documentElement.classList.toggle('sidebar-is-collapsed');
    localStorage.setItem('sidebar-collapsed', collapsed ? 'true' : 'false');
  };

  window.showPopup = function (message, type) {
    type = type || 'info';
    var box = document.getElementById('u-popup-box');
    if (!box) return;

    if (typeof document.ariaNotify === 'function') {
      try { document.ariaNotify(message); } catch (_) {}
    } else {
      var live = document.getElementById('console-aria-live') || document.getElementById('bastiq-aria-live');
      if (live) {
        live.textContent = '';
        setTimeout(function () { live.textContent = message; }, 20);
      }
    }

    var item = document.createElement('div');
    item.className = 'toast-item toast-' + type;
    var span = document.createElement('span');
    span.textContent = message;
    var closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.style.cssText = 'background:none;border:none;color:#94a3b8;cursor:pointer;font-size:15px;line-height:1;padding:0 2px;';
    closeBtn.innerHTML = '&times;';

    function removeToast() {
      item.remove();
      if (box.children.length === 0) {
        if (typeof box.hidePopover === 'function') {
          try { box.hidePopover(); } catch (_) {}
        }
        box.classList.remove('is-open-fallback');
      }
    }
    closeBtn.addEventListener('click', removeToast);
    item.appendChild(span);
    item.appendChild(closeBtn);
    box.appendChild(item);

    if (typeof box.showPopover === 'function') {
      try { box.showPopover(); } catch (_) { box.classList.add('is-open-fallback'); }
    } else {
      box.classList.add('is-open-fallback');
    }

    setTimeout(function tick() {
      if (item.contains(document.activeElement)) {
        setTimeout(tick, 2000);
        return;
      }
      removeToast();
    }, type === 'error' ? 6000 : 3800);
  };

  window.consolePost = async function (url, payload) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {})
    });
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      var msg = data.error || data.message || ('Request failed (HTTP ' + res.status + ')');
      window.showPopup(msg, 'error');
      throw new Error(msg);
    }
    if (data.message) window.showPopup(data.message, 'success');
    return data;
  };

  window.refreshZones = async function (silent) {
    if (document.hidden) return;
    if (document.querySelector('dialog[open]')) return;
    if (document.querySelector('[data-dirty="true"]')) return;
    try {
      var res = await fetch(window.location.href, { headers: { 'X-Console-Refresh': '1' } });
      if (!res.ok) return;
      var html = await res.text();
      var doc = new DOMParser().parseFromString(html, 'text/html');
      document.querySelectorAll('[data-refresh-zone]').forEach(function (cur) {
        var key = cur.getAttribute('data-refresh-zone');
        var next = doc.querySelector('[data-refresh-zone="' + key + '"]');
        if (next) cur.innerHTML = next.innerHTML;
      });
      if (!silent) window.showPopup('Refreshed', 'info');
    } catch (_) {}
  };

  var lastClick = 0;
  var liveTimer = null;
  window.handleRefreshButton = function (btn) {
    var now = Date.now();
    if (now - lastClick <= 350) {
      lastClick = 0;
      if (liveTimer) {
        clearInterval(liveTimer);
        liveTimer = null;
        btn.classList.remove('btn-success', 'live-pulse');
        window.showPopup('Live auto-refresh disabled', 'info');
      } else {
        btn.classList.add('btn-success', 'live-pulse');
        liveTimer = setInterval(function () { window.refreshZones(true); }, 1000);
        window.showPopup('Live auto-refresh (1s) enabled', 'success');
      }
      return;
    }
    lastClick = now;
    setTimeout(function () {
      if (lastClick === now) window.refreshZones(false);
    }, 360);
  };

  document.addEventListener('DOMContentLoaded', function () {
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      document.querySelectorAll('dialog[closedby="any"]').forEach(function (dlg) {
        dlg.addEventListener('click', function (ev) {
          if (ev.target !== dlg) return;
          var rect = dlg.getBoundingClientRect();
          var inside = rect.top <= ev.clientY && ev.clientY <= rect.top + rect.height &&
                       rect.left <= ev.clientX && ev.clientX <= rect.left + rect.width;
          if (!inside) dlg.close();
        });
      });
    }

    var tip = document.getElementById('sidebar-tooltip');
    document.querySelectorAll('#sidebar .sidebar-link').forEach(function (link) {
      link.addEventListener('mouseenter', function () {
        if (!document.documentElement.classList.contains('sidebar-is-collapsed') || !tip) return;
        var text = link.getAttribute('data-tip');
        if (!text) return;
        var r = link.getBoundingClientRect();
        tip.textContent = text;
        tip.style.top = (r.top + r.height / 2 - 12) + 'px';
        tip.style.left = (r.right + 8) + 'px';
        tip.classList.add('visible');
      });
      link.addEventListener('mouseleave', function () {
        if (tip) tip.classList.remove('visible');
      });
    });

    window.restoreColumnVisibility();
  });

  // Reusable column visibility persistence (keyed by pathname)
  function colVisKey() {
    return 'console-col-vis:' + window.location.pathname;
  }
  function applyHiddenColumns(hiddenCols) {
    var style = document.getElementById('console-dynamic-col-styles');
    if (!style) {
      style = document.createElement('style');
      style.id = 'console-dynamic-col-styles';
      document.head.appendChild(style);
    }
    var valid = (Array.isArray(hiddenCols) ? hiddenCols : []).filter(function (c) {
      return typeof c === 'string' && /^col-[a-z0-9-]+$/.test(c);
    });
    style.textContent = valid.map(function (c) { return '.' + c + ' { display: none !important; }'; }).join('\n');
  }
  window.restoreColumnVisibility = function () {
    try {
      var raw = localStorage.getItem(colVisKey());
      if (!raw) return;
      var saved = JSON.parse(raw);
      if (Array.isArray(saved)) applyHiddenColumns(saved);
    } catch (_) {}
  };
  window.toggleColumnVisibility = function (colClass) {
    if (!/^col-[a-z0-9-]+$/.test(colClass)) return;
    var hidden = [];
    try {
      var raw = localStorage.getItem(colVisKey());
      if (raw) hidden = JSON.parse(raw);
      if (!Array.isArray(hidden)) hidden = [];
    } catch (_) { hidden = []; }
    var idx = hidden.indexOf(colClass);
    if (idx >= 0) hidden.splice(idx, 1); else hidden.push(colClass);
    localStorage.setItem(colVisKey(), JSON.stringify(hidden));
    applyHiddenColumns(hidden);
  };

  window.copyToClipboard = async function (text, label) {
    try {
      await navigator.clipboard.writeText(text);
      window.showPopup((label || 'Copied') + ' copied to clipboard', 'success');
    } catch (_) {
      window.showPopup('Clipboard copy unavailable', 'warning');
    }
  };
})();
