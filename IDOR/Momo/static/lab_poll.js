/* Polls /__lab/status every 3s and updates the tiny corner badge.
   Deliberately does NOT run confetti here — celebration lives only in the
   Arena, so the SaaS app's immersion stays intact. This is just a quiet
   "n/2 found" indicator for your own tracking. */
(function () {
  const badge = document.getElementById("lab-status-badge");
  if (!badge) return;

  function poll() {
    fetch("/__lab/status")
      .then((r) => r.json())
      .then((data) => {
        const n = data.solved_server || 0;
        badge.textContent = n > 0 ? `${n}/2 server-detected` : "";
      })
      .catch(() => {});
  }

  poll();
  setInterval(poll, 3000);
})();
