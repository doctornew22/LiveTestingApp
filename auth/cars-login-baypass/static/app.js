/* CrashDesk shell helpers: user dropdown + toast notifications. */
(function () {
  'use strict';

  var btn = document.getElementById('user-menu-btn');
  var dropdown = document.getElementById('user-dropdown');

  function closeMenu() {
    if (!btn || !dropdown) return;
    dropdown.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
  }

  if (btn && dropdown) {
    btn.addEventListener('click', function (event) {
      event.stopPropagation();
      var open = dropdown.hidden;
      dropdown.hidden = !open;
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    document.addEventListener('click', function (event) {
      if (!dropdown.hidden && !dropdown.contains(event.target) && event.target !== btn) {
        closeMenu();
      }
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') closeMenu();
    });
  }

  window.showToast = function (message, tone) {
    var root = document.getElementById('toast-root');
    if (!root) return;
    var el = document.createElement('div');
    el.className = 'toast' + (tone ? ' toast-' + tone : '');
    el.textContent = message;
    root.appendChild(el);
    window.setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 3200);
  };
})();
