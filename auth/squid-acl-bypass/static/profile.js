/* Profile page: lightweight validation + save-button pending state. */
(function () {
  'use strict';

  var form = document.getElementById('profile-form');
  var saveBtn = document.getElementById('profile-save-btn');
  if (!form || !saveBtn) return;

  form.addEventListener('submit', function (event) {
    var nameField = form.querySelector('input[name="fullName"]');
    if (nameField && !nameField.value.trim()) {
      event.preventDefault();
      nameField.focus();
      window.showToast('Full name is required.', 'error');
      return;
    }
    saveBtn.disabled = true;
    saveBtn.classList.add('btn-inline-spinner');
    saveBtn.textContent = 'Saving';
  });
})();
