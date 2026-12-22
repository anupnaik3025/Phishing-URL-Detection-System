document.addEventListener("DOMContentLoaded", () => {
  const root = document.documentElement;
  if (localStorage.getItem("phishguard-theme") === "light") {
    root.setAttribute("data-theme", "light");
  }
  if (localStorage.getItem("phishguard-fx") === "off") {
    root.setAttribute("data-fx", "off");
  }

  const fxBtn = document.querySelector("#fx-toggle");
  const updateFxLabel = () => {
    if (!fxBtn) return;
    fxBtn.textContent = root.getAttribute("data-fx") === "off" ? "Effects: Off" : "Effects: On";
  };
  updateFxLabel();

  if (fxBtn) {
    fxBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-fx") === "off" ? "on" : "off";
      if (next === "off") {
        root.setAttribute("data-fx", "off");
      } else {
        root.removeAttribute("data-fx");
      }
      localStorage.setItem("phishguard-fx", next);
      updateFxLabel();
    });
  }

  const themeToggle = document.querySelector("#theme-toggle");
  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      if (next === "light") {
        root.setAttribute("data-theme", "light");
      } else {
        root.removeAttribute("data-theme");
      }
      localStorage.setItem("phishguard-theme", next);
    });
  }

  // Animated matrix hex-packet stream background on canvas.
  const canvas = document.querySelector("#hacker-bg");
  if (canvas && canvas.getContext) {
    const ctx = canvas.getContext("2d");
    const chars = "0123456789ABCDEF$#@*+/:=<>[]{}";
    const fontSize = 14;
    let columns = 0;
    let drops = [];

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      columns = Math.max(1, Math.floor(canvas.width / fontSize));
      drops = Array.from({ length: columns }, () => Math.floor(Math.random() * -40));
    };
    resize();
    window.addEventListener("resize", resize);

    const draw = () => {
      if (root.getAttribute("data-fx") === "off" || root.getAttribute("data-theme") === "light") {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        return;
      }
      ctx.fillStyle = "rgba(3, 6, 8, 0.08)";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `${fontSize}px "JetBrains Mono", monospace`;

      for (let i = 0; i < drops.length; i++) {
        const ch = chars[Math.floor(Math.random() * chars.length)];
        const x = i * fontSize;
        const y = drops[i] * fontSize;
        ctx.fillStyle = Math.random() > 0.92 ? "#00e5ff" : "#00ff88";
        ctx.fillText(ch, x, y);
        if (y > canvas.height && Math.random() > 0.975) {
          drops[i] = 0;
        }
        drops[i]++;
      }
    };
    setInterval(draw, 55);
  }

  const form = document.querySelector("#scan-form");
  const input = document.querySelector("#url");
  const clearBtn = document.querySelector("#clear-url");
  const submitBtn = document.querySelector("#submit-btn");
  const traceEl = document.querySelector("#scan-trace");

  if (input && form) {
    input.addEventListener("keydown", event => {
      if (event.key === "Enter") {
        event.preventDefault();
        form.requestSubmit();
      }
    });

    form.addEventListener("submit", () => {
      if (traceEl) {
        traceEl.textContent = "Checking link spelling, fake lookalikes, scam lists, and AI risk score...";
      }
      if (submitBtn && !submitBtn.disabled) {
        const label = submitBtn.querySelector("span");
        if (label) label.textContent = "Checking...";
      }
    });
  }

  if (clearBtn && input) {
    clearBtn.addEventListener("click", () => {
      input.value = "";
      input.focus();
    });
  }

  document.querySelectorAll(".sample-chip").forEach(chip => {
    chip.addEventListener("click", () => {
      if (!input || !form) return;
      input.value = chip.dataset.url || "";
      form.requestSubmit();
    });
  });

  const copyBtn = document.querySelector("#copy-report");
  const jsonEl = document.querySelector("#result-json");
  if (copyBtn && jsonEl) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(jsonEl.textContent.trim());
        copyBtn.textContent = "Copied!";
        setTimeout(() => {
          copyBtn.textContent = "Copy Report";
        }, 1600);
      } catch {
        copyBtn.textContent = "Unavailable";
      }
    });
  }
});
