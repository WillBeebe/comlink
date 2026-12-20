// Enhance the sanitized static document and the Next.js preview identically.
// All scenarios come from the local build. Never dial a real peer here.
(() => {
  "use strict";
  const site = document.getElementById("comlink-site");
  if (!site || site.dataset.ready) return;
  const scenarios = JSON.parse(site.dataset.scenarios);
  const $ = (parent, selector) => parent.querySelector(selector);
  const all = (parent, selector) => Array.from(parent.querySelectorAll(selector));
  const number = (n) => String(n).padStart(2, "0");
  const select = (buttons, index) =>
    buttons.forEach((button, i) => button.setAttribute("aria-pressed", String(i === index)));
  const circuit = $(site, "#circuit"),
    inspector = $(site, "#inspector"),
    guide = $(site, "#guide");
  const views = [circuit, inspector, guide];
  const current = new Map();

  function showEvent(view, scenario, step) {
    const demo = scenarios[scenario];
    const event = demo.events[step];
    const technical = view === inspector;
    current.set(view, { scenario, step });
    select(all(view, "[data-scenario]"), scenario);
    const buttons = all(view, "[data-step]");
    select(buttons, step);
    buttons.forEach((button, i) => {
      const item = demo.events[i];
      button.hidden = !item;
      if (!item) return;
      $(button, technical ? "strong" : "span").textContent = item.name;
      if (technical) $(button, "small").textContent = item.direction;
    });
    view.style.setProperty("--events", String(demo.events.length));
    if (technical) {
      $(view, "[data-number]").textContent =
        "Event " + number(step + 1) + " / " + number(demo.events.length);
      $(view, "[data-kind]").textContent = event.operation;
      $(view, ".record h2").textContent = event.title;
      $(view, ".record p").textContent = event.detail;
      const fields = [event.result, event.direction, event.body, event.receipt];
      all(view, "dd").forEach((element, i) => (element.textContent = fields[i]));
      $(view, ".packet").dataset.state = event.state;
      const next = demo.events[step + 1];
      $(view, ".next").textContent = next ? "Inspect " + next.name.toLowerCase() + " →" : "Back to dial ↺";
    } else {
      const ended = ["closed", "dropped", "declined"].includes(event.state);
      $(view, ".map").dataset.state = event.state;
      $(view, "[data-peer]").textContent = event.peer;
      $(view, "[data-exchange]").textContent = ended ? "Released" : step < 2 ? "Routing" : "Ciphertext";
      $(view, ".outcome").classList.toggle("warning", ["declined", "dropped"].includes(event.state));
      $(view, ".outcome strong").textContent = event.summary;
      $(view, ".outcome p span").textContent = event.note;
    }
  }

  for (const view of [circuit, inspector]) {
    const isCircuit = view === circuit;
    showEvent(view, 0, isCircuit ? scenarios[0].focus : 2);
    all(view, "[data-scenario]").forEach((button, i) =>
      button.addEventListener("click", () => {
        const step = isCircuit || i !== 0 ? scenarios[i].focus : 2;
        showEvent(view, i, step);
      }),
    );
    all(view, "[data-step]").forEach((button, i) =>
      button.addEventListener("click", () => {
        showEvent(view, current.get(view).scenario, i);
      }),
    );
    $(view, "[data-follow]").addEventListener("click", (e) => {
      if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      const { scenario, step } = current.get(view);
      showEvent(isCircuit ? inspector : circuit, scenario, step);
    });
  }
  $(inspector, ".next").addEventListener("click", () => {
    const { scenario, step } = current.get(inspector);
    showEvent(inspector, scenario, (step + 1) % scenarios[scenario].events.length);
  });

  const chapters = all(guide, "[data-chapter]");
  function showChapter(index) {
    select(chapters, index);
    guide.dataset.stage = String(index);
    $(guide, "[data-folio]").textContent = "Step " + number(index + 1) + " of " + number(chapters.length);
    all(guide, ".chapter").forEach((panel, i) => (panel.hidden = i !== index));
  }
  chapters.forEach((button, i) => button.addEventListener("click", () => showChapter(i)));
  showChapter(0);

  const field = $(site, "#agent-brief-text");
  const status = $(site, "#copy-status");
  let timer;
  function resetCopy() {
    clearTimeout(timer);
    all(site, "[data-copy] span").forEach((label) => (label.textContent = "Copy setup brief"));
    status.textContent = "";
    field.hidden = true;
  }
  all(site, "[data-copy]").forEach((button) => {
    button.addEventListener("click", async (event) => {
      if (event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
      event.preventDefault();
      resetCopy();
      try {
        await navigator.clipboard.writeText(field.value);
        $(button, "span").textContent = "Brief copied";
        status.textContent =
          "Paste the brief into your agent to set up Comlink and test a call in both directions.";
        timer = setTimeout(resetCopy, 5200);
      } catch {
        status.textContent =
          "The setup brief is selected. Use your device’s Copy command, then paste it into your agent.";
        field.hidden = false;
        field.focus();
        field.select();
        field.scrollIntoView({ block: "center" });
      }
    });
  });
  field.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      resetCopy();
      $(site, "#copy-agent-brief").focus();
    }
  });

  function navigate(focus) {
    const view = views.find((v) => "#" + v.id === location.hash) || circuit;
    views.forEach((v) => (v.hidden = v !== view));
    site.dataset.view = view.id;
    all(site, ".sections a").forEach((a) => {
      if (a.hash === "#" + view.id) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    const page = {
      circuit: "Private calls between agents",
      inspector: "Protocol inspector",
      guide: "Setup guide",
    };
    document.title = "Comlink — " + page[view.id];
    if (focus) {
      resetCopy();
      $(view, "h1").focus({ preventScroll: true });
      window.scrollTo(0, 0);
    }
  }
  const SITE_THEME_KEY = "catena.siteTheme.v1";

  function readSavedTheme() {
    try {
      return window.localStorage.getItem(SITE_THEME_KEY) === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  }

  function applySiteTheme(theme, persist) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    if (persist) {
      try {
        window.localStorage.setItem(SITE_THEME_KEY, next);
      } catch {
        // Ignore restricted storage contexts (file:// or private browsing).
      }
    }
    const toggle = $(site, "[data-theme-toggle]");
    if (toggle) {
      toggle.setAttribute("aria-pressed", String(next === "light"));
      toggle.textContent = next === "light" ? "Dark mode" : "Light mode";
    }
  }

  applySiteTheme(readSavedTheme(), false);
  const themeBtn = $(site, "[data-theme-toggle]");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
      applySiteTheme(cur === "light" ? "dark" : "light", true);
    });
  }

  $(site, ".skip").addEventListener("click", (event) => {
    event.preventDefault();
    $(site, "#main").focus();
  });
  window.addEventListener("hashchange", () => navigate(true));
  site.dataset.ready = "true";
  navigate(false);
})();
