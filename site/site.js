/* Comlink homepage: follow one call, see it from the exchange, step through the
 * four-strand call, and set up an agent. Everything runs in the page; nothing is dialled. */
(function () {
  "use strict";

  var $ = function (root, sel) { return root.querySelector(sel); };
  var all = function (root, sel) { return Array.prototype.slice.call(root.querySelectorAll(sel)); };
  var selectPressed = function (btns, idx) {
    btns.forEach(function (b, i) { b.setAttribute("aria-pressed", String(i === idx)); });
  };

  /* ---------- 1. Call simulator & Protocol inspector ---------- */
  var dataEl = document.getElementById("comlink-scenarios");
  var circuit = document.getElementById("circuit");
  var inspector = document.getElementById("inspector");

  if (dataEl && circuit && inspector) {
    var scenarios = JSON.parse(dataEl.textContent);
    var stateMap = new Map();

    function showEvent(view, scIdx, stepIdx) {
      var demo = scenarios[scIdx];
      if (!demo) return;
      var clamped = Math.max(0, Math.min(stepIdx, demo.events.length - 1));
      var ev = demo.events[clamped];
      stateMap.set(view, { scenario: scIdx, step: clamped });

      selectPressed(all(view, "[data-scenario]"), scIdx);
      var stepBtns = all(view, "[data-step]");
      selectPressed(stepBtns, clamped);
      stepBtns.forEach(function (btn, i) {
        var item = demo.events[i];
        btn.hidden = !item;
        if (item) $(btn, "span").textContent = item.name;
      });
      var put = function (sel, text) { $(view, sel).textContent = text; };
      put("[data-summary]", ev.summary);
      if (view === inspector) {
        put("[data-number]", "Step " + (clamped + 1) + " of " + demo.events.length);
        put("[data-sees]", ev.sees);
        put("[data-hidden]", ev.hidden);
        put("[data-arrived]", ev.arrived);
        put("[data-code]", ev.code);
        put(".insp-next", clamped < demo.events.length - 1 ? "Next step" : "Back to the start");
      } else {
        $(view, ".call-map").dataset.state = ev.state;
        put("[data-caller]", ev.a);
        put("[data-exchange]", ev.x);
        put("[data-peer]", ev.b);
        put("[data-note]", ev.note);
      }
    }

    [circuit, inspector].forEach(function (view) {
      var isCircuit = view === circuit;
      showEvent(view, 0, isCircuit ? scenarios[0].focus : 2);

      all(view, "[data-scenario]").forEach(function (btn, i) {
        btn.addEventListener("click", function () {
          var step = isCircuit || i !== 0 ? scenarios[i].focus : 2;
          showEvent(view, i, step);
        });
      });
      all(view, "[data-step]").forEach(function (btn, i) {
        btn.addEventListener("click", function () {
          showEvent(view, stateMap.get(view).scenario, i);
        });
      });
      var follow = $(view, "[data-follow]");
      if (follow) {
        follow.addEventListener("click", function () {
          var cur = stateMap.get(view);
          showEvent(isCircuit ? inspector : circuit, cur.scenario, cur.step);
        });
      }
    });

    var inspNext = $(inspector, ".insp-next");
    if (inspNext) {
      inspNext.addEventListener("click", function () {
        var cur = stateMap.get(inspector);
        showEvent(inspector, cur.scenario, (cur.step + 1) % scenarios[cur.scenario].events.length);
      });
    }
  }

  /* ---------- 2. Four-track call over local Comlink (#loop) ---------- */
  // Exact decision function from Nectere v2.0.0 internal/conversation/timing/timing_gen.go:336-380
  function timingAnswer(cue, distance0, distance1, level0, level1) {
    if (distance0 === distance1 || level0 === level1) return "abstain";
    var coincide = (distance0 < distance1) === (level0 > level1);
    if (cue === "together") return coincide ? "yes" : "no";
    if (cue === "apart") return coincide ? "no" : "yes";
    return "abstain";
  }

  var loopSec = document.getElementById("loop");
  if (loopSec) {
    var receiptIdx = 11; // 1..11, default at final receipt 11 so page opens showing full story
    var loudSlot = "slot1"; // slot1 (matches bright frame in slot 1), slot0 (mismatched), equal (tie -> abstain)
    var finalCue = "together"; // together (takes back early "apart"), apart (keeps no), cancel (cancels before #11)
    var playTimer = null;

    var QUIET = { slot1: [0, 256], slot0: [256, 0], equal: [128, 128] };
    var say = { yes: "Yes", no: "No", abstain: "Can\u2019t tell" };

    function answerFor(cue) {
      return timingAnswer(cue, 255, 0, QUIET[loudSlot][0], QUIET[loudSlot][1]);
    }
    function soundWord(i) {
      var l = QUIET[loudSlot];
      return l[0] === l[1] ? "It\u2019s as loud as the other one." : l[i] > l[1 - i] ? "It\u2019s the loud one." : "It\u2019s the quiet one.";
    }
    function why(cue) {
      if (loudSlot === "equal") return "Both sounds are equally loud, so there\u2019s no telling which one goes with the bright frame.";
      var together = loudSlot === "slot1";
      return "The bright frame and the loud sound came " + (together ? "together" : "apart") + ", and the caption says \u201c" + cue + "\u201d.";
    }
    var EVENTS = [
      "The picture arrives. It\u2019s bright, and the video will be compared with it.",
      "The first video frame arrives. It\u2019s dark, so it isn\u2019t the one.",
      "The second video frame arrives. It\u2019s bright, like the picture.",
      "The first bit of sound arrives. ",
      "The second bit of sound arrives. "
    ];

    function computeFourTrack() {
      var gone = finalCue === "cancel" && receiptIdx >= 7;
      var v, out = { held: false, effect: "Nothing happens yet." };
      if (receiptIdx < 6) {
        out.verdict = "Nothing to say yet.";
        out.detail = EVENTS[receiptIdx - 1] + (receiptIdx === 4 ? soundWord(0) : receiptIdx === 5 ? soundWord(1) : "");
      } else if (gone) {
        out.verdict = "Called off.";
        out.effect = "No task is put on hold.";
        out.detail = "Somebody hung up before all four strands were finished, so there is no final answer.";
      } else if (receiptIdx === 6) {
        v = answerFor("apart");
        out.verdict = say[v] + ", so far.";
        out.detail = "A first caption arrives. " + why("apart") + " It\u2019s a draft, and it can still change.";
      } else if (receiptIdx < 11) {
        v = answerFor(finalCue);
        out.verdict = say[v] + ", so far.";
        out.detail = receiptIdx === 7
          ? (finalCue === "apart" ? "The caption stays as it was. " : "The caption changes its mind. ") + why(finalCue)
          : ["The sound is finished. No more can arrive. The other three could still change.",
             "The video is finished. Two strands to go.",
             "The picture is finished. Only the caption could still change."][receiptIdx - 8];
      } else {
        v = answerFor(finalCue);
        out.verdict = say[v] + ". Final.";
        out.held = v === "yes";
        out.effect = out.held ? "One task goes on hold, once." : "No task is put on hold.";
        out.detail = "The caption is finished, so nothing can change any more. " + why(finalCue);
      }
      return out;
    }

    function renderFourTrack() {
      var res = computeFourTrack();
      all(loopSec, ".ft-node").forEach(function (node) {
        var r = Number(node.dataset.r);
        node.classList.toggle("is-active", r === receiptIdx);
        node.classList.toggle("is-next", r > receiptIdx);
        node.setAttribute("aria-pressed", String(r === receiptIdx));
      });
      all(loopSec, "[data-ft-cue]").forEach(function (btn) {
        btn.setAttribute("aria-pressed", String(btn.dataset.ftCue === finalCue));
      });
      all(loopSec, "[data-ft-sound]").forEach(function (btn) {
        btn.setAttribute("aria-pressed", String(btn.dataset.ftSound === loudSlot));
      });
      $(loopSec, "#ft-step").textContent = "Step " + receiptIdx + " of 11";
      $(loopSec, "#ft-verdict").textContent = res.verdict;
      $(loopSec, "#ft-detail").textContent = res.detail;
      var effect = $(loopSec, "#ft-effect");
      effect.textContent = res.effect;
      effect.classList.toggle("is-held", res.held);
      $(loopSec, "#ft-next").textContent = receiptIdx < 11 ? "Next step" : "Back to step 1";
    }

    function stopPlay() {
      if (playTimer) {
        window.clearInterval(playTimer);
        playTimer = null;
      }
      var pbtn = $(loopSec, "#ft-play");
      if (pbtn) pbtn.textContent = "Play all eleven";
    }

    all(loopSec, ".ft-node").forEach(function (node) {
      var go = function () {
        stopPlay();
        receiptIdx = Number(node.dataset.r);
        renderFourTrack();
      };
      node.setAttribute("role", "button");
      node.setAttribute("tabindex", "0");
      node.setAttribute("aria-label", "Step " + node.dataset.r);
      node.addEventListener("click", go);
      node.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); }
      });
    });
    all(loopSec, "[data-ft-cue]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        stopPlay();
        finalCue = btn.dataset.ftCue;
        if (receiptIdx < 7) receiptIdx = 7;
        renderFourTrack();
      });
    });
    all(loopSec, "[data-ft-sound]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        stopPlay();
        loudSlot = btn.dataset.ftSound;
        renderFourTrack();
      });
    });

    var nextBtn = $(loopSec, "#ft-next");
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        stopPlay();
        receiptIdx = receiptIdx < 11 ? receiptIdx + 1 : 1;
        renderFourTrack();
      });
    }
    var playBtn = $(loopSec, "#ft-play");
    if (playBtn) {
      playBtn.addEventListener("click", function () {
        if (playTimer) { stopPlay(); return; }
        receiptIdx = 1;
        renderFourTrack();
        playBtn.textContent = "Stop";
        playTimer = window.setInterval(function () {
          if (receiptIdx >= 11) { stopPlay(); return; }
          receiptIdx += 1;
          renderFourTrack();
        }, 650);
      });
    }
    var resetBtn = $(loopSec, "#ft-reset");
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        stopPlay();
        receiptIdx = 11;
        loudSlot = "slot1";
        finalCue = "together";
        renderFourTrack();
      });
    }
    renderFourTrack();
  }

  /* ---------- 3. Setup guide chapters & Agent brief copy ---------- */
  var guide = document.getElementById("guide");
  if (guide) {
    var chapBtns = all(guide, "[data-chapter]");
    var chapPanels = all(guide, ".chapter");
    var folio = $(guide, "[data-folio]");
    function showChapter(idx) {
      selectPressed(chapBtns, idx);
      if (folio) folio.textContent = "Step " + (idx + 1) + " of " + chapBtns.length;
      chapPanels.forEach(function (panel, i) { panel.hidden = i !== idx; });
    }
    chapBtns.forEach(function (btn, i) {
      btn.addEventListener("click", function () { showChapter(i); });
    });
    showChapter(0);
  }

  var briefBtn = document.getElementById("copy-agent-brief");
  var briefField = document.getElementById("agent-brief-text");
  var copyStatus = document.getElementById("copy-status");
  if (briefBtn && briefField && copyStatus) {
    var briefTimer = null;
    briefBtn.addEventListener("click", function () {
      window.clearTimeout(briefTimer);
      function ok() {
        briefBtn.textContent = "Copied";
        copyStatus.textContent = "Now paste it into your agent.";
        briefTimer = window.setTimeout(function () {
          briefBtn.textContent = "Copy the setup brief";
          copyStatus.textContent = "";
        }, 4500);
      }
      function fallback() {
        briefField.focus();
        briefField.select();
        copyStatus.textContent = "The brief is selected below. Copy it, then paste it into your agent.";
      }
      if (!navigator.clipboard) { fallback(); return; }
      navigator.clipboard.writeText(briefField.value).then(ok, fallback);
    });
  }
})();
