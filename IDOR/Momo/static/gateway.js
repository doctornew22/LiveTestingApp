/* Gateway page: add-policy modal with backdrop/Esc close and focus handoff. */
(function () {
  'use strict';

  var modal = document.getElementById('policy-modal');
  var openBtn = document.getElementById('open-policy-btn');

  function open() {
    if (!modal) return;
    modal.hidden = false;
    var first = modal.querySelector('input[name="name"]');
    if (first) first.focus();
  }

  function close() {
    if (!modal) return;
    modal.hidden = true;
  }

  if (openBtn && modal) {
    openBtn.addEventListener('click', open);
  }

  document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var target = document.getElementById(btn.getAttribute('data-close-modal'));
      if (target) target.hidden = true;
    });
  });

  if (modal) {
    modal.addEventListener('click', function (event) {
      if (event.target === modal) close();
    });
  }

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && modal && !modal.hidden) close();
  });
})();
