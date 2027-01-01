/* Profile page: client-side access-level check, copy API token, and
   feedback toasts. */
function profileChk() {
  var form = document.getElementById('profile-form');
  if (!form) return true;

  var currentRole = form.getAttribute('data-role') || 'member';
  var select = form.accessLevel;
  if (!select) return true;

  var requested = select.value;
  if (currentRole !== 'owner' && requested && requested !== currentRole) {
    return false;
  }
  return true;
}

window.profileChk = profileChk;

(function () {
  'use strict';

  var form = document.getElementById('profile-form');
  var errorBox = document.getElementById('profile-client-error');

  if (form) {
    form.addEventListener('submit', function (event) {
      if (!profileChk()) {
        event.preventDefault();
        if (errorBox) {
          errorBox.textContent = 'Only organization owners can change access levels.';
          errorBox.hidden = false;
        }
        return;
      }
      if (errorBox) errorBox.hidden = true;
    });
  }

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
