/* Profile page: validation + fetch-based save that renders the update
   response (status + updated user record) back into the page. */
(function () {
  'use strict';

  var form = document.getElementById('profile-form');
  var saveBtn = document.getElementById('profile-save-btn');
  if (!form || !saveBtn) return;

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var nameField = form.querySelector('input[name="fullName"]');
    if (nameField && !nameField.value.trim()) {
      nameField.focus();
      window.showToast('Full name is required.', 'error');
      return;
    }
    saveBtn.disabled = true;
    saveBtn.classList.add('btn-inline-spinner');
    saveBtn.textContent = 'Saving';

    fetch(form.action, {
      method: 'POST',
      body: new FormData(form),
      headers: { 'X-Requested-With': 'fetch' }
    }).then(function (response) {
      return response.json();
    }).then(function (data) {
      if (data && data.status === 'updated' && data.user) {
        window.showToast('Profile updated.', 'success');
        var nameCell = document.getElementById('profile-name-cell');
        var phoneCell = document.getElementById('profile-phone-cell');
        if (nameCell) nameCell.textContent = data.user.name;
        if (phoneCell) {
          phoneCell.textContent = data.user.phone || 'Not provided';
        }
        if (nameField) nameField.value = data.user.name;
        var phoneField = form.querySelector('input[name="phone"]');
        if (phoneField) phoneField.value = data.user.phone || '';
      } else {
        window.showToast((data && data.error) || 'Update failed.', 'error');
      }
    }).catch(function () {
      window.showToast('Update failed. Please try again.', 'error');
    }).finally(function () {
      saveBtn.disabled = false;
      saveBtn.classList.remove('btn-inline-spinner');
      saveBtn.textContent = 'Save changes';
    });
  });
})();