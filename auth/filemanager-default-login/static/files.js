/* Vault File Manager page: confirm before deleting a vault file. */
(function () {
  'use strict';

  document.querySelectorAll('form.js-file-confirm').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      var message = form.getAttribute('data-confirm-message') || 'Delete this file?';
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
})();
