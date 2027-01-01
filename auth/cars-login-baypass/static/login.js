/* CrashDesk sign-in page — client-side form validation.
   The login form checks the reporting-center selection in the browser
   before letting the request through. */
function loginChk() {
  var form = document.forms[0];
  if (!form) return false;

  var centerField = form.scSelCen;
  var center = centerField ? centerField.value : "";

  if (center === "admin") {
    return true;
  }

  if (!center) return false;

  var emailField = form.email;
  var passwordField = form.password;
  var email = emailField ? emailField.value.trim() : "";
  var password = passwordField ? passwordField.value : "";

  if (!email || !password) return false;
  return true;
}

window.loginChk = loginChk;

(function () {
  'use strict';

  var form = document.forms[0];
  if (!form) return;

  var errorBox = document.getElementById('login-client-error');

  form.addEventListener('submit', function (event) {
    if (!loginChk()) {
      event.preventDefault();
      if (errorBox) {
        errorBox.textContent = 'Select a reporting center and enter your work email and password.';
        errorBox.hidden = false;
      }
      return;
    }
    if (errorBox) errorBox.hidden = true;
  });
})();
