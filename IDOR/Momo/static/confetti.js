/* Minimal canvas confetti — rises from the bottom like falling petals in
   reverse. No external libraries. Call window.labConfetti(bursts). */
(function () {
  function burstOnce(canvas, ctx, colors) {
    const pieces = [];
    const n = 80;
    for (let i = 0; i < n; i++) {
      pieces.push({
        x: Math.random() * canvas.width,
        y: canvas.height + Math.random() * 40,
        vx: (Math.random() - 0.5) * 3,
        vy: -(4 + Math.random() * 6),
        size: 4 + Math.random() * 5,
        color: colors[Math.floor(Math.random() * colors.length)],
        rot: Math.random() * Math.PI,
        vr: (Math.random() - 0.5) * 0.3,
        life: 0,
      });
    }

    let frame = 0;
    const maxFrames = 140;

    function tick() {
      frame++;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      pieces.forEach((p) => {
        p.vy += 0.07; // gravity
        p.x += p.vx;
        p.y += p.vy;
        p.rot += p.vr;
        ctx.save();
        ctx.translate(p.x, p.y);
        ctx.rotate(p.rot);
        ctx.fillStyle = p.color;
        ctx.fillRect(-p.size / 2, -p.size / 2, p.size, p.size * 0.6);
        ctx.restore();
      });
      if (frame < maxFrames) {
        requestAnimationFrame(tick);
      } else {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
      }
    }
    tick();
  }

  window.labConfetti = function (bursts) {
    bursts = bursts || 1;
    let canvas = document.getElementById("lab-confetti-canvas");
    if (!canvas) {
      canvas = document.createElement("canvas");
      canvas.id = "lab-confetti-canvas";
      canvas.style.position = "fixed";
      canvas.style.inset = "0";
      canvas.style.pointerEvents = "none";
      canvas.style.zIndex = "99999";
      document.body.appendChild(canvas);
    }
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const ctx = canvas.getContext("2d");
    const colors = ["#f43f5e", "#f59e0b", "#10b981", "#4f46e5", "#ec4899"];

    let i = 0;
    const gap = 450; // ms between bursts when bursts > 1
    function next() {
      burstOnce(canvas, ctx, colors);
      i++;
      if (i < bursts) setTimeout(next, gap);
    }
    next();
  };
})();
