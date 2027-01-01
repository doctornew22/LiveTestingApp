(function () {
  var form = document.getElementById("settings-form");
  var errorBox = document.getElementById("form-error");
  var saveBtn = document.getElementById("save-settings-btn");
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
            param: "org",
            value: {
              orgName: document.getElementById("orgName").value
            },
            op: "a"
          }
        ]
      }
    };

    fetch("/app/settings/update", {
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
          if (window.showToast) window.showToast("Organization updated", "success");
          var orgDisplay = document.querySelector(".org-switcher span");
          if (orgDisplay) orgDisplay.textContent = res.data.response.orgName;
        } else {
          errorBox.textContent = (res.data && res.data.message) || "Could not save settings.";
          errorBox.hidden = false;
        }
      })
      .catch(function () {
        errorBox.textContent = "Network error.";
        errorBox.hidden = false;
      })
      .finally(function () {
        saveBtn.disabled = false;
        saveBtn.textContent = "Save changes";
      });
  });
})();
