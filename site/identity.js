/* Comlink interactive identity gesture: Pull the cord (ON AIR <-> FREE).
 * No eval, no inline handlers. */
(function () {
  "use strict";

  var SLUG = "comlink";
  var NAME = "Comlink";
  var WORLD_TITLE = "The night exchange";
  var DESCRIPTION = "A cream patch cord joins two switchboard jacks.";
  var DISCLOSURE = "This is a drawing, not a live call.";
  var INITIAL = 1;
  var TAU = Math.PI * 2;
  var sin = Math.sin, cos = Math.cos, abs = Math.abs;
  var black = '"Archivo Black","Arial Black",Arial,sans-serif';
  var mono = '"IBM Plex Mono",ui-monospace,Menlo,Consolas,monospace';

  function rep(n, fn) { var s = ""; for (var j = 0; j < n; j++) s += fn(j); return s; }
  function f(n) { return Math.round(n * 100) / 100; }
  function R(x, y, b, h, c, rx) {
    return '<rect x="' + f(x) + '" y="' + f(y) + '" width="' + f(b) + '" height="' + f(h) + '" rx="' + (rx || 0) + '" fill="' + c + '"/>';
  }
  function C(x, y, r, c, s, a) {
    return '<circle cx="' + f(x) + '" cy="' + f(y) + '" r="' + f(r) + '" fill="' + (c || "none") + '" stroke="' + (s || "none") + '" stroke-width="' + (a || 1) + '"/>';
  }
  function P(d, s, a, cap) {
    return '<path d="' + d + '" fill="none" stroke="' + s + '" stroke-width="' + a + '"' + (cap ? ' stroke-linecap="round"' : "") + '/>';
  }
  function L(x, y, u, v2, c, a) {
    return P("M" + f(x) + "," + f(y) + "L" + f(u) + "," + f(v2), c, a || 1, false);
  }
  function T(s, x, y, size, clr, cls, wt, anc, ls) {
    return '<text x="' + x + '" y="' + y + '" text-anchor="' + (anc || "middle") + '" fill="' + clr + '" class="' + (cls || "") + '" font-size="' + size + '" font-weight="' + (wt || 400) + '" letter-spacing="' + (ls || 0) + '">' + s + "</text>";
  }

  function renderArt(v) {
    var bg = "#ff4d1f", cream = "#fff1d6", ink = "#17110f";
    var d = R(0, 0, 800, 480, bg);
    d += T("comlink", 38, 114, 96, ink, "d", 400, "start", -5);
    d += rep(4, function (j) { return L(585, 54 + j * 13, 753 - j * 13, 54 + j * 13, ink, 6); });
    [149, 651].forEach(function (x) {
      d += C(x, 236, 83, ink) + C(x, 236, 72, "none", cream, 2) + C(x, 236, 60, "none", bg, 8) + C(x, 236, 36, "#080e12", cream, 3);
      d += rep(14, function (j) { return C(x + 46 * cos(j * TAU / 14), 236 + 46 * sin(j * TAU / 14), 3, cream); });
    });
    var cord = v
      ? "M149 236C149 477 347 467 400 306S651 109 651 236"
      : "M149 236C149 496 392 471 449 358Q468 316 513 316";
    d += P(cord, ink, 41, true) + P(cord, cream, 29, true) + P(cord, "#ffd9a8", 4, false);
    if (!v) {
      d += R(494, 286, 69, 60, ink, 10) + R(562, 305, 72, 22, cream, 5) + R(610, 305, 6, 22, ink);
    }
    d += C(149, 236, 22, cream, ink, 6) + (v ? C(651, 236, 22, cream, ink, 6) : "");
    d += rep(15, function (j) {
      var h = v ? 12 + abs(sin(j * 0.8) * cos(j * 0.24)) * 74 : 4;
      return R(303 + j * 10, 199 - h / 2, 5, h, ink, 2);
    });
    d += T(v ? "ON AIR" : "FREE", 751, 443, 26, ink, "m", 700, "end", 3);
    return '<svg xmlns="http://www.w3.org/2000/svg" class="cid-art" role="img" aria-label="' + NAME + " " + WORLD_TITLE + " (" + (v ? "ON AIR" : "FREE") + ')" viewBox="0 0 800 480" width="800" height="480"><title>' + NAME + " / " + WORLD_TITLE + "</title><desc>" + DESCRIPTION + "</desc>" + d + "</svg>";
  }

  function mount(hostEl) {
    if (!hostEl || hostEl.dataset.cidMounted === "true") return null;
    hostEl.dataset.cidMounted = "true";
    var state = INITIAL;

    var stageEl = hostEl.querySelector("[data-cid-stage]");
    var controlsEl = hostEl.querySelector("[data-cid-controls]");
    var replyEl = hostEl.querySelector("[data-cid-reply]");

    if (!stageEl) {
      hostEl.textContent = "";
      stageEl = document.createElement("div");
      stageEl.className = "cid-stage";
      stageEl.setAttribute("data-cid-stage", SLUG);
      stageEl.setAttribute("role", "button");
      stageEl.tabIndex = 0;
      stageEl.setAttribute("aria-label", "Toggle patch cord between connected and free");

      var side = document.createElement("div");
      side.className = "cid-side";
      replyEl = document.createElement("p");
      replyEl.className = "cid-reply";
      replyEl.setAttribute("data-cid-reply", SLUG);
      replyEl.setAttribute("aria-live", "polite");
      controlsEl = document.createElement("div");
      controlsEl.className = "cid-controls";
      controlsEl.setAttribute("data-cid-controls", SLUG);
      var discEl = document.createElement("p");
      discEl.className = "cid-disclosure";
      discEl.textContent = DISCLOSURE;

      side.appendChild(replyEl);
      side.appendChild(controlsEl);
      side.appendChild(discEl);
      hostEl.appendChild(stageEl);
      hostEl.appendChild(side);
    }

    function render(rebuild) {
      var connected = state === 1;
      stageEl.innerHTML = renderArt(state);
      stageEl.dataset.cordState = connected ? "on-air" : "free";
      if (replyEl) {
        replyEl.textContent = connected
          ? "Two agents are on the line. Only they can hear it."
          : "Line free. The call is gone and there’s no transcript to show.";
      }
      if (controlsEl && rebuild) {
        var prevFocus = Array.prototype.indexOf.call(controlsEl.children, document.activeElement);
        controlsEl.textContent = "";

        var toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.id = "cord-toggle";
        toggleBtn.className = "cid-btn cid-btn-strong";
        toggleBtn.setAttribute("aria-pressed", String(!connected));
        toggleBtn.textContent = connected ? "Pull the plug" : "Reconnect";
        toggleBtn.addEventListener("click", function () { set(1 - state, true); });
        controlsEl.appendChild(toggleBtn);

        var resetBtn = document.createElement("button");
        resetBtn.type = "button";
        resetBtn.id = "cord-reset";
        resetBtn.className = "cid-btn";
        resetBtn.setAttribute("data-cid-reset", "true");
        resetBtn.textContent = "Start over";
        resetBtn.addEventListener("click", function () { set(INITIAL, true); });
        controlsEl.appendChild(resetBtn);

        if (prevFocus >= 0 && controlsEl.children[prevFocus]) {
          controlsEl.children[prevFocus].focus({ preventScroll: true });
        }
      }
    }

    function set(nextV, rebuild) {
      state = nextV ? 1 : 0;
      render(rebuild !== false);
    }

    stageEl.addEventListener("click", function () { set(1 - state, true); });
    stageEl.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        set(1 - state, true);
      }
    });

    render(true);
    return {
      getState: function () { return state; },
      setState: function (v) { set(v, true); },
      reset: function () { set(INITIAL, true); }
    };
  }

  function boot() {
    document.querySelectorAll('[data-cid-mount="' + SLUG + '"]').forEach(mount);
  }

  window.CatenaIdentity = window.CatenaIdentity || {};
  window.CatenaIdentity[SLUG] = { slug: SLUG, name: NAME, mount: mount, renderArt: renderArt };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
