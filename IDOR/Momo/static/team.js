/* Team page: invite modal + confirm-before-remove modal. */
(function () {
  'use strict';

  var inviteModal = document.getElementById('invite-modal');
  var openInvite = document.getElementById('open-invite-btn');
  var confirmModal = document.getElementById('confirm-modal');
  var confirmTitle = document.getElementById('confirm-modal-title');
  var confirmMessage = document.getElementById('confirm-modal-message');
  var confirmOk = document.getElementById('confirm-ok-btn');
  var pendingForm = null;

  function open(modal) {
    if (!modal) return;
    modal.hidden = false;
    var first = modal.querySelector('input, select, button');
    if (first) first.focus();
  }

  function close(modal) {
    if (!modal) return;
    modal.hidden = true;
  }

  if (openInvite && inviteModal) {
    openInvite.addEventListener('click', function () {
      open(inviteModal);
    });
  }

  document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var modal = document.getElementById(btn.getAttribute('data-close-modal'));
      close(modal);
    });
  });

  if (inviteModal) {
    inviteModal.addEventListener('click', function (event) {
      if (event.target === inviteModal) close(inviteModal);
    });
  }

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
        form.submit();
      }
    });
  }

  if (confirmModal) {
    confirmModal.addEventListener('click', function (event) {
      if (event.target === confirmModal) close(confirmModal);
    });
  }

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
    if (inviteModal && !inviteModal.hidden) close(inviteModal);
    if (confirmModal && !confirmModal.hidden) close(confirmModal);
  });
})();
