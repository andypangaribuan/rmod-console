/* rmod-console UI Runtime (theme, sidebar, Top-Layer toasts, dialog fallback, fetch JSON, live zones) */
(function () {
  var VALID_TOAST_TYPES = { info: true, success: true, warning: true, error: true };

  function storageGet(key) {
    try { return localStorage.getItem(key); } catch (_) { return null; }
  }
  function storageSet(key, val) {
    try { localStorage.setItem(key, val); } catch (_) {}
  }

  window.toggleTheme = function () {
    var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', cur);
    storageSet('theme', cur);
  };

  window.toggleSidebar = function () {
    var collapsed = document.documentElement.classList.toggle('sidebar-is-collapsed');
    storageSet('sidebar-collapsed', collapsed ? 'true' : 'false');
    var tip = document.getElementById('sidebar-tooltip');
    if (tip) tip.classList.remove('visible');
  };

  window.showPopup = function (message, type) {
    type = VALID_TOAST_TYPES[type] ? type : 'info';
    var box = document.getElementById('u-popup-box');
    if (!box) return;

    var text = String(message == null ? '' : message);
    if (typeof document.ariaNotify === 'function') {
      try { document.ariaNotify(text); } catch (_) {}
    } else {
      var live = document.getElementById('console-aria-live');
      if (live) {
        live.textContent = '';
        setTimeout(function () { live.textContent = text; }, 20);
      }
    }

    var item = document.createElement('div');
    item.className = 'toast-item toast-' + type;
    var span = document.createElement('span');
    span.textContent = text;
    var closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.style.cssText = 'background:none;border:none;color:#94a3b8;cursor:pointer;font-size:15px;line-height:1;padding:0 2px;';
    closeBtn.textContent = '\u00d7';

    var dismissTimer = null;
    function removeToast() {
      if (dismissTimer !== null) {
        clearTimeout(dismissTimer);
        dismissTimer = null;
      }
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

    dismissTimer = setTimeout(function tick() {
      if (item.contains(document.activeElement)) {
        dismissTimer = setTimeout(tick, 2000);
        return;
      }
      removeToast();
    }, type === 'error' ? 6000 : 3800);
  };

  window.consolePost = async function (url, payload) {
    var res;
    try {
      res = await fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify(payload || {})
      });
    } catch (_) {
      var netMsg = 'Network error — unable to reach console server';
      window.showPopup(netMsg, 'error');
      throw new Error(netMsg);
    }

    var ct = (res.headers.get('content-type') || '').toLowerCase();
    if (res.redirected && ct.indexOf('text/html') >= 0) {
      var expMsg = 'Session expired — redirecting to sign in';
      window.showPopup(expMsg, 'warning');
      window.location.href = res.url;
      throw new Error(expMsg);
    }

    var data = {};
    if (res.status !== 204 && ct.indexOf('application/json') >= 0) {
      data = await res.json().catch(function () { return {}; });
    } else if (res.status !== 204) {
      data = await res.json().catch(function () { return {}; });
    }

    if (!res.ok) {
      var msg = data.error || data.message || ('Request failed (HTTP ' + res.status + ')');
      window.showPopup(msg, 'error');
      if (res.status === 401 && data.login_url) {
        setTimeout(function () { window.location.href = data.login_url; }, 600);
      }
      throw new Error(msg);
    }
    if (data.message) window.showPopup(data.message, 'success');
    return data;
  };

  var refreshing = false;
  var liveTimer = null;
  var liveBtn = null;

  function stopLiveRefresh() {
    if (liveTimer) {
      clearInterval(liveTimer);
      liveTimer = null;
    }
    if (liveBtn) {
      liveBtn.classList.remove('btn-success', 'live-pulse');
      liveBtn = null;
    }
  }

  window.refreshZones = async function (silent) {
    if (refreshing) return;
    if (document.hidden) return;
    if (document.querySelector('dialog[open]')) return;
    if (document.querySelector('[data-dirty="true"]')) return;
    refreshing = true;
    try {
      var res = await fetch(window.location.href, {
        credentials: 'same-origin',
        headers: { 'X-Console-Refresh': '1' }
      });
      if (res.status === 401) {
        stopLiveRefresh();
        window.showPopup('Session expired — please sign in again', 'warning');
        return;
      }
      if (res.redirected) {
        try {
          var nextUrl = new URL(res.url, window.location.origin);
          if (nextUrl.pathname !== window.location.pathname) {
            stopLiveRefresh();
            window.location.href = res.url;
            return;
          }
        } catch (_) {}
      }
      if (!res.ok) return;
      var html = await res.text();
      // Re-check modal & dirty state after network round-trip to prevent async clobbering
      if (document.hidden || document.querySelector('dialog[open]') || document.querySelector('[data-dirty="true"]')) {
        return;
      }
      var doc = new DOMParser().parseFromString(html, 'text/html');
      var nextZones = Object.create(null);
      doc.querySelectorAll('[data-refresh-zone]').forEach(function (el) {
        var k = el.getAttribute('data-refresh-zone');
        if (k) nextZones[k] = el;
      });
      document.querySelectorAll('[data-refresh-zone]').forEach(function (cur) {
        var key = cur.getAttribute('data-refresh-zone');
        if (key && Object.prototype.hasOwnProperty.call(nextZones, key)) {
          cur.innerHTML = nextZones[key].innerHTML;
        }
      });
      if (!silent) window.showPopup('Refreshed', 'info');
    } catch (_) {
    } finally {
      refreshing = false;
    }
  };

  var lastClick = 0;
  window.handleRefreshButton = function (btn) {
    var now = Date.now();
    if (now - lastClick <= 350) {
      lastClick = 0;
      if (liveTimer) {
        stopLiveRefresh();
        window.showPopup('Live auto-refresh disabled', 'info');
      } else {
        if (btn) {
          btn.classList.add('btn-success', 'live-pulse');
          liveBtn = btn;
        }
        liveTimer = setInterval(function () {
          if (liveBtn && !document.body.contains(liveBtn)) {
            stopLiveRefresh();
            return;
          }
          window.refreshZones(true);
        }, 1000);
        window.showPopup('Live auto-refresh (1s) enabled', 'success');
      }
      return;
    }
    lastClick = now;
    setTimeout(function () {
      if (lastClick === now) window.refreshZones(false);
    }, 360);
  };

  // Delegated fallback for browsers without native HTMLDialogElement.closedBy ("any")
  if (typeof HTMLDialogElement !== 'undefined' && !('closedBy' in HTMLDialogElement.prototype)) {
    var backdropMouseDownDialog = null;
    document.addEventListener('mousedown', function (ev) {
      if (ev.target instanceof HTMLDialogElement && ev.target.getAttribute('closedby') === 'any') {
        backdropMouseDownDialog = ev.target;
      } else {
        backdropMouseDownDialog = null;
      }
    });
    document.addEventListener('click', function (ev) {
      if (!backdropMouseDownDialog || ev.target !== backdropMouseDownDialog || ev.detail === 0) {
        backdropMouseDownDialog = null;
        return;
      }
      var dlg = backdropMouseDownDialog;
      backdropMouseDownDialog = null;
      var rect = dlg.getBoundingClientRect();
      var inside = rect.top <= ev.clientY && ev.clientY <= rect.top + rect.height &&
                   rect.left <= ev.clientX && ev.clientX <= rect.left + rect.width;
      if (!inside) dlg.close();
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    var tip = document.getElementById('sidebar-tooltip');
    function showTip(link) {
      if (window.innerWidth < 1024 || !document.documentElement.classList.contains('sidebar-is-collapsed') || !tip) return;
      var text = link.getAttribute('data-tip');
      if (!text) return;
      var r = link.getBoundingClientRect();
      tip.textContent = text;
      tip.style.top = (r.top + r.height / 2 - 12) + 'px';
      tip.style.left = (r.right + 8) + 'px';
      tip.classList.add('visible');
    }
    function hideTip() {
      if (tip) tip.classList.remove('visible');
    }
    document.querySelectorAll('#sidebar .sidebar-link').forEach(function (link) {
      link.addEventListener('mouseenter', function () { showTip(link); });
      link.addEventListener('mouseleave', hideTip);
      link.addEventListener('focus', function () { showTip(link); });
      link.addEventListener('blur', hideTip);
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
      var raw = storageGet(colVisKey());
      if (!raw) return;
      var saved = JSON.parse(raw);
      if (Array.isArray(saved)) applyHiddenColumns(saved);
    } catch (_) {}
  };
  window.toggleColumnVisibility = function (colClass) {
    if (!/^col-[a-z0-9-]+$/.test(colClass)) return;
    var hidden = [];
    try {
      var raw = storageGet(colVisKey());
      if (raw) hidden = JSON.parse(raw);
      if (!Array.isArray(hidden)) hidden = [];
    } catch (_) { hidden = []; }
    var idx = hidden.indexOf(colClass);
    if (idx >= 0) hidden.splice(idx, 1); else hidden.push(colClass);
    storageSet(colVisKey(), JSON.stringify(hidden));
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
