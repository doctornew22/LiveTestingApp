// Registration page wiring — posts the params.updates protocol with an
// "account" entry to /app/register. Errors render inline (#form-error),
// never via alert(). Success redirects to /dashboard.
(function () {
  var form = document.getElementById("register-form");
  var errorBox = document.getElementById("form-error");
  if (!form) return;

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    errorBox.hidden = true;
    errorBox.textContent = "";

    var body = {
      params: {
        updates: [
          {
            param: "account",
            value: {
              orgName: form.orgName.value,
              name: form.name.value,
              userEmail: form.userEmail.value,
              userPassword: form.userPassword.value
            },
            op: "a"
          }
        ]
      }
    };

    fetch("/app/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    })
      .then(function (r) {
        return r.json().then(function (data) {
          return { status: r.status, data: data };
        });
      })
      .then(function (res) {
        if (res.data && res.data.error === false) {
          window.location = "/dashboard";
          return;
        }
        errorBox.textContent =
          (res.data && res.data.message) || "Registration failed.";
        errorBox.hidden = false;
      })
      .catch(function () {
        errorBox.textContent = "Network error — is the lab server running?";
        errorBox.hidden = false;
      });
  });
})();
