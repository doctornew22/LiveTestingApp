(function () {
  var inviteBtn = document.getElementById("invite-btn");
  var inviteModal = document.getElementById("invite-modal");
  var inviteForm = document.getElementById("invite-form");
  var closeInvite = document.getElementById("close-invite");

  var roleModal = document.getElementById("role-modal");
  var roleForm = document.getElementById("role-form");
  var closeRole = document.getElementById("close-role");
  var roleTargetText = document.getElementById("role-target-text");
  var transferBtn = document.getElementById("transfer-btn");

  // Invite logic
  if (inviteBtn) {
    inviteBtn.addEventListener("click", function () {
      inviteModal.hidden = false;
      document.getElementById("invName").focus();
    });
  }
  if (closeInvite) {
    closeInvite.addEventListener("click", function () { inviteModal.hidden = true; });
  }

  if (inviteForm) {
    inviteForm.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var btn = document.getElementById("send-invite-btn");
      btn.disabled = true;
      btn.textContent = "Inviting…";

      var body = {
        params: {
          updates: [{
            param: "invite",
            value: {
              name: inviteForm.name.value,
              email: inviteForm.email.value,
              role: inviteForm.role.value
            },
            op: "a"
          }]
        }
      };

      fetch("/app/team/invite", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      })
      .then(r => r.json())
      .then(data => {
        if (data.error === false) {
          window.showToast("Invite sent to " + data.response.email, "success");
          inviteModal.hidden = true;
          inviteForm.reset();
          setTimeout(() => location.reload(), 1000);
        } else {
          document.getElementById("invite-error").textContent = data.message;
          document.getElementById("invite-error").hidden = false;
        }
      })
      .finally(() => {
        btn.disabled = false;
        btn.textContent = "Send invitation";
      });
    });
  }

  // Manage logic
  document.getElementById("team-table").addEventListener("click", function (ev) {
    var row = ev.target.closest("tr");
    if (!row) return;
    var userId = row.dataset.userId;
    var email = row.dataset.email;

    if (ev.target.classList.contains("btn-remove")) {
      if (!confirm("Remove " + email + " from organization?")) return;
      
      var body = { params: { updates: [{ param: "remove", value: { userId: userId }, op: "a" }] } };
      fetch("/app/team/remove", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }).then(r => r.json()).then(data => {
        if (data.error === false) {
          window.showToast("Member removed", "success");
          row.remove();
        } else {
          window.showToast(data.message, "error");
        }
      });
    }

    if (ev.target.classList.contains("btn-role")) {
      document.getElementById("roleUserId").value = userId;
      roleTargetText.textContent = "Changing role for " + email;
      roleModal.hidden = false;
    }
  });

  if (closeRole) {
    closeRole.addEventListener("click", function () { roleModal.hidden = true; });
  }

  if (roleForm) {
    roleForm.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var userId = document.getElementById("roleUserId").value;
      var role = roleForm.role.value;
      
      var body = { params: { updates: [{ param: "role", value: { userId: userId, role: role }, op: "a" }] } };
      fetch("/app/team/role", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }).then(r => r.json()).then(data => {
        if (data.error === false) {
          window.showToast("Role updated", "success");
          roleModal.hidden = true;
          location.reload();
        } else {
          window.showToast(data.message, "error");
        }
      });
    });
  }

  if (transferBtn) {
    transferBtn.addEventListener("click", function () {
      var userId = document.getElementById("roleUserId").value;
      if (!confirm("Are you sure? You will lose Owner privileges.")) return;

      var body = { params: { updates: [{ param: "transfer", value: { userId: userId }, op: "a" }] } };
      fetch("/app/team/transfer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }).then(r => r.json()).then(data => {
        if (data.error === false) {
          window.showToast("Ownership transferred", "success");
          location.reload();
        } else {
          window.showToast(data.message, "error");
        }
      });
    });
  }

  // Backdrop click to close modals
  window.addEventListener("click", function (ev) {
    if (ev.target === inviteModal) inviteModal.hidden = true;
    if (ev.target === roleModal) roleModal.hidden = true;
  });
})();
