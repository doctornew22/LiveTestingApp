// Profile page: inline edit of name/phone via POST /app/profile/update.
// Success -> shared showToast (app.js) + topbar name/avatar refresh;
// errors render inline. Submit button disabled while in flight
// (pro-ui-designer components.md form rule).
(function () {
  var form = document.getElementById("profile-form");
  var errorBox = document.getElementById("form-error");
  var saveBtn = document.getElementById("save-btn");
  if (!form) return;

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    errorBox.hidden = true;
    errorBox.textContent = "";
    saveBtn.disabled = true;
    saveBtn.textContent = "Saving…";

    var body = {
      params: {
        updates: [
          {
            param: "profile",
            value: {
              name: document.getElementById("name").value,
              phone: document.getElementById("phone").value
            },
            op: "a"
          }
        ]
      }
    };

    fetch("/app/profile/update", {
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
          if (window.showToast) window.showToast("Changes saved", "success");
          var newName = res.data.response.name;
          var menuName = document.querySelector(".user-menu-name");
          if (menuName) menuName.textContent = newName;
          var avatar = document.querySelector(".avatar");
          if (avatar) {
            var parts = newName.split(" ");
            avatar.textContent = parts[0][0] + (parts[1] ? parts[1][0] : "");
          }
        } else {
          errorBox.textContent =
            (res.data && res.data.message) || "Could not save changes.";
          errorBox.hidden = false;
        }
      })
      .catch(function () {
        errorBox.textContent = "Network error — is the lab server running?";
        errorBox.hidden = false;
      })
      .finally(function () {
        saveBtn.disabled = false;
        saveBtn.textContent = "Save changes";
      });
  });
})();
