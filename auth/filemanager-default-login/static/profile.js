/* Profile page: copy API token to clipboard and show feedback. */
(function () {
  'use strict';

  var copyBtn = document.getElementById('copy-token-btn');
  if (copyBtn) {
    copyBtn.addEventListener('click', function () {
      var targetId = copyBtn.getAttribute('data-copy-target');
      var el = document.getElementById(targetId);
      var text = el ? el.textContent.trim() : '';
      if (!text) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          window.showToast('API token copied to clipboard.', 'success');
        }).catch(function () {
          window.showToast('Could not copy automatically. Select the token and copy it.', 'error');
        });
      } else {
        window.showToast('Clipboard is unavailable in this browser.', 'error');
      }
    });
  }
})();
