document.addEventListener("DOMContentLoaded", () => {
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("phishguard-theme");
  if (savedTheme === "light") {
    root.setAttribute("data-theme", "light");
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

  const form = document.querySelector("#scan-form");
  const input = document.querySelector("#url");
  const clearBtn = document.querySelector("#clear-url");
  const submitBtn = document.querySelector("#submit-btn");

  if (input && form) {
    input.addEventListener("keydown", event => {
      if (event.key === "Enter") {
        event.preventDefault();
        form.requestSubmit();
      }
    });

    form.addEventListener("submit", () => {
      if (submitBtn && !submitBtn.disabled) {
        const label = submitBtn.querySelector("span");
        if (label) label.textContent = "Scanning...";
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
          copyBtn.textContent = "Copy JSON";
        }, 1600);
      } catch {
        copyBtn.textContent = "Unavailable";
      }
    });
  }
});
