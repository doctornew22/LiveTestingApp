// OrbitPay Business — app shell behavior: shared toast helper, user-menu
// dropdown, logout. Loaded by base.html on every authenticated page.
// No inline JS allowed.

// Shared toast helper (pro-ui-designer components.md: build once, reuse
// everywhere instead of alert()). type: "success" | "error".
window.showToast = function (message, type) {
  var host = document.getElementById("toast-host");
  if (!host) {
    host = document.createElement("div");
    host.id = "toast-host";
    document.body.appendChild(host);
  }
  var el = document.createElement("div");
  el.className = "toast toast-" + (type || "success");
  el.textContent = message;
  host.appendChild(el);
  void el.offsetWidth; // force reflow so the transition runs
  el.classList.add("toast-visible");
  setTimeout(function () {
    el.classList.remove("toast-visible");
    setTimeout(function () { el.remove(); }, 250);
  }, 3000);
};

(function () {
  var trigger = document.getElementById("user-menu-trigger");
  var dropdown = document.getElementById("user-menu-dropdown");
  var logoutBtn = document.getElementById("logout-btn");

  if (trigger && dropdown) {
    trigger.addEventListener("click", function (ev) {
      ev.stopPropagation();
      dropdown.hidden = !dropdown.hidden;
    });
    document.addEventListener("click", function () {
      dropdown.hidden = true;
    });
    dropdown.addEventListener("click", function (ev) {
      ev.stopPropagation();
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") dropdown.hidden = true;
    });
  }

  if (logoutBtn) {
    logoutBtn.addEventListener("click", function () {
      fetch("/app/logout", { method: "POST" })
        .catch(function () { /* still redirect below */ })
        .then(function () { window.location = "/login"; });
    });
  }
})();
