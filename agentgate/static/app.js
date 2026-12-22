(() => {
  "use strict";

  const indicator = document.querySelector("[data-loading-indicator]");
  const toast = document.querySelector("[data-toast]");

  const showLoading = (on) => {
    if (indicator) indicator.hidden = !on;
  };

  const showToast = (message) => {
    if (!toast) return;
    toast.textContent = message;
    toast.hidden = false;
    window.setTimeout(() => {
      toast.hidden = true;
    }, 5000);
  };

  document.querySelectorAll("form[data-loading]").forEach((form) => {
    form.addEventListener("submit", () => {
      const button = form.querySelector("button[type=submit]");
      if (button) {
        button.disabled = true;
        button.setAttribute("aria-busy", "true");
      }
      showLoading(true);
    });
  });

  document.querySelectorAll("[data-refresh]").forEach((button) => {
    button.addEventListener("click", async () => {
      showLoading(true);
      button.disabled = true;
      try {
        const response = await fetch(window.location.href, {
          headers: { Accept: "text/html" },
        });
        if (!response.ok) throw new Error(`Refresh failed (${response.status})`);
        const text = await response.text();
        const doc = new DOMParser().parseFromString(text, "text/html");
        const fresh = doc.querySelector("#main");
        const current = document.querySelector("#main");
        if (fresh && current) current.innerHTML = fresh.innerHTML;
      } catch (error) {
        showToast(error.message);
      } finally {
        button.disabled = false;
        showLoading(false);
      }
    });
  });

  document.querySelectorAll("form[data-async]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      showLoading(true);
      try {
        const response = await fetch(form.action, {
          method: (form.method || "POST").toUpperCase(),
          body: new FormData(form),
        });
        if (!response.ok) throw new Error(`Action failed (${response.status})`);
        window.location.reload();
      } catch (error) {
        showToast(error.message);
      } finally {
        showLoading(false);
      }
    });
  });
})();
