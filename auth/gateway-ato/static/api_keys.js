(function () {
  var createBtn = document.getElementById("create-key-btn");
  var modal = document.getElementById("key-modal");
  var form = document.getElementById("key-form");
  var reveal = document.getElementById("key-reveal");
  var closeBtn = document.getElementById("close-key");
  var doneBtn = document.getElementById("done-key");

  if (createBtn) {
    createBtn.addEventListener("click", function () {
      form.hidden = false;
      reveal.hidden = true;
      modal.hidden = false;
      document.getElementById("keyLabel").focus();
    });
  }

  if (closeBtn) closeBtn.addEventListener("click", function () { modal.hidden = true; });
  if (doneBtn) doneBtn.addEventListener("click", function () { location.reload(); });

  if (form) {
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var btn = document.getElementById("save-key-btn");
      btn.disabled = true;
      btn.textContent = "Generating…";

      var body = {
        params: {
          updates: [{
            param: "apikey",
            value: { label: form.label.value },
            op: "a"
          }]
        }
      };

      fetch("/app/api-keys/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      })
      .then(r => r.json())
      .then(data => {
        if (data.error === false) {
          form.hidden = true;
          reveal.hidden = false;
          document.getElementById("new-key-value").textContent = data.response.api_key;
        } else {
          window.showToast(data.message, "error");
        }
      })
      .finally(() => {
        btn.disabled = false;
        btn.textContent = "Generate key";
      });
    });
  }

  var table = document.getElementById("keys-table");
  if (table) {
    table.addEventListener("click", function (ev) {
      if (ev.target.classList.contains("btn-revoke")) {
        var row = ev.target.closest("tr");
        var keyId = row.dataset.keyId;
        if (!confirm("Revoke this API key? Systems using it will lose access immediately.")) return;

        var body = { params: { updates: [{ param: "apikey", value: { keyId: keyId }, op: "a" }] } };
        fetch("/app/api-keys/revoke", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        }).then(r => r.json()).then(data => {
          if (data.error === false) {
            window.showToast("Key revoked", "success");
            row.remove();
          } else {
            window.showToast(data.message, "error");
          }
        });
      }
    });
  }

  window.addEventListener("click", function (ev) {
    if (ev.target === modal) modal.hidden = true;
  });
})();
