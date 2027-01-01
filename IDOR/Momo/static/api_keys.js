/* API keys page: create-key modal + confirm-before-revoke modal. */
(function () {
  'use strict';

  var createModal = document.getElementById('create-key-modal');
  var openBtn = document.getElementById('open-key-btn');
  var confirmModal = document.getElementById('confirm-modal');
  var confirmTitle = document.getElementById('confirm-modal-title');
  var confirmMessage = document.getElementById('confirm-modal-message');
  var confirmOk = document.getElementById('confirm-ok-btn');
  var pendingForm = null;

  function open(modal, focusSelector) {
    if (!modal) return;
    modal.hidden = false;
    var field = focusSelector ? modal.querySelector(focusSelector) : null;
    if (!field) field = modal.querySelector('input, select, button');
    if (field) field.focus();
  }

  function close(modal) {
    if (!modal) return;
    modal.hidden = true;
  }

  if (openBtn && createModal) {
    openBtn.addEventListener('click', function () {
      open(createModal, 'input[name="name"]');
    });
  }

  document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      close(document.getElementById(btn.getAttribute('data-close-modal')));
    });
  });

  [createModal, confirmModal].forEach(function (modal) {
    if (!modal) return;
    modal.addEventListener('click', function (event) {
      if (event.target === modal) close(modal);
    });
  });

  document.querySelectorAll('form.js-confirm').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      if (!confirmModal) return;
      event.preventDefault();
      pendingForm = form;
      confirmTitle.textContent = form.getAttribute('data-confirm-title') || 'Confirm action';
      confirmMessage.textContent = form.getAttribute('data-confirm-message') || 'Are you sure?';
      open(confirmModal);
    });
  });

  if (confirmOk) {
    confirmOk.addEventListener('click', function () {
      if (pendingForm) {
        var form = pendingForm;
        pendingForm = null;
        close(confirmModal);
        if (form.classList.contains('js-revoke-fetch')) {
          fetch(form.action, {
            method: 'POST',
            headers: { 'X-Requested-With': 'fetch' }
          }).then(function (response) {
            return response.json();
          }).then(function (data) {
            if (data && data.status === 'revoked') {
              window.showToast('API key revoked.', 'success');
            } else {
              window.showToast((data && data.error) || 'Revoke failed.', 'error');
            }
            window.setTimeout(function () { window.location.reload(); }, 700);
          }).catch(function () {
            window.showToast('Revoke failed. Please try again.', 'error');
          });
        } else {
          form.submit();
        }
      }
    });
  }

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
    if (createModal && !createModal.hidden) close(createModal);
    if (confirmModal && !confirmModal.hidden) close(confirmModal);
  });
})();
