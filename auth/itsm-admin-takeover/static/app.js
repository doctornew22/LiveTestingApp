/* Trueline Service Desk — shell interactions (no inline scripts). */
(function () {
  "use strict";

  // User menu dropdown
  var triggers = document.querySelectorAll("[data-menu-trigger]");
  triggers.forEach(function (trigger) {
    var target = document.getElementById(trigger.getAttribute("data-menu-trigger"));
    if (!target) return;
    trigger.addEventListener("click", function (event) {
      event.stopPropagation();
      var willOpen = !target.classList.contains("open");
      document.querySelectorAll(".dropdown.open").forEach(function (menu) {
        menu.classList.remove("open");
      });
      if (willOpen) target.classList.add("open");
      trigger.setAttribute("aria-expanded", willOpen ? "true" : "false");
    });
  });

  document.addEventListener("click", function (event) {
    document.querySelectorAll(".dropdown.open").forEach(function (menu) {
      if (!menu.contains(event.target)) {
        menu.classList.remove("open");
      }
    });
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      document.querySelectorAll(".dropdown.open").forEach(function (menu) {
        menu.classList.remove("open");
      });
    }
  });

  // Destructive form confirmation
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });

  // Copy-to-clipboard buttons
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy");
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var original = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () { btn.textContent = original; }, 1600);
        });
      }
    });
  });

  // Auto-submit filter selects marked with data-autosubmit
  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () {
      if (select.form) select.form.submit();
    });
  });

  // Success toasts: auto-dismiss after a few seconds or on close
  document.querySelectorAll("[data-toast]").forEach(function (toast) {
    var dismissed = false;
    function dismiss() {
      if (dismissed) return;
      dismissed = true;
      toast.classList.add("is-leaving");
      setTimeout(function () { toast.remove(); }, 220);
    }
    var close = toast.querySelector("[data-toast-close]");
    if (close) close.addEventListener("click", dismiss);
    setTimeout(dismiss, 4500);
  });

  // Modals (backdrop click, Esc close, focus first field on open)
  function closeModals() {
    document.querySelectorAll(".modal-backdrop.open").forEach(function (backdrop) {
      backdrop.classList.remove("open");
    });
    document.body.classList.remove("modal-open");
  }

  function openModal(id) {
    var backdrop = document.getElementById(id);
    if (!backdrop) return;
    document.querySelectorAll(".modal-backdrop.open").forEach(function (other) {
      other.classList.remove("open");
    });
    backdrop.classList.add("open");
    document.body.classList.add("modal-open");
    var first = backdrop.querySelector("input:not([type=hidden]), select, textarea");
    if (first) first.focus();
  }

  document.querySelectorAll("[data-modal-open]").forEach(function (btn) {
    btn.addEventListener("click", function (event) {
      event.preventDefault();
      openModal(btn.getAttribute("data-modal-open"));
    });
  });

  document.querySelectorAll("[data-modal-close]").forEach(function (btn) {
    btn.addEventListener("click", function (event) {
      event.preventDefault();
      closeModals();
    });
  });

  document.querySelectorAll(".modal-backdrop").forEach(function (backdrop) {
    backdrop.addEventListener("click", function (event) {
      if (event.target === backdrop) closeModals();
    });
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") closeModals();
  });
})();
