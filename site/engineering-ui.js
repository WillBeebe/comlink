// Controls on /engineering.html: the stalled-lane switch and the six-message byte comparison.
(function () {
  "use strict";

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  /* DWG CAT-COM-002: slow one lane down and watch its chunks move over */
  var LANES = {
    calm: {
      a: "42 ms round trip, window 16", b: "48 ms round trip, window 16", c: "51 ms round trip, window 12",
      a1: "42 ms", a2: "window 16", b1: "48 ms", b2: "window 16", c1: "51 ms", c2: "w. 12",
      status: "All three lanes share the load.", button: "Slow down lane B"
    },
    stalled: {
      a: "42 ms, plus B\u2019s resent chunks", b: "620 ms round trip, window 8", c: "51 ms, plus B\u2019s resent chunks",
      a1: "42 ms", a2: "+ B\u2019s work", b1: "620 ms", b2: "window 8", c1: "51 ms", c2: "+ B\u2019s",
      status: "B stalled. Its window halves.", button: "Bring lane B back"
    }
  };
  function initMeshToggle() {
    var btn = document.getElementById("com2-congest-toggle");
    var plate = document.getElementById("dwg-02");
    if (!btn || !plate) return;
    var stalled = false;

    function apply() {
      var now = stalled ? LANES.stalled : LANES.calm;
      btn.setAttribute("aria-pressed", String(stalled));
      btn.textContent = now.button;
      plate.classList.toggle("is-stalled", stalled);
      plate.querySelectorAll("[data-m]").forEach(function (el) { el.textContent = now[el.dataset.m]; });
    }
    btn.addEventListener("click", function () { stalled = !stalled; apply(); });
    apply();
  }

  /* DWG CAT-COM-003 Interactive 6-Payload Byte Density Comparator */
  var PAYLOADS = [
    {
      heading: "1. task_dispatch, one message",
      jsonBytes: 386, encBytes: 236, sealBytes: 365, sayBytes: 522,
      jsonLbl: "386 B (1.00x)", encLbl: "236 B (1.64x)", sealLbl: "365 B (1.06x)", sayLbl: "522 B (0.74x)",
      encSub: "1.64x denser (-38.9%, 118 u16 tokens)",
      sealSub: "1.06x (-5.4%, +129 B Ed25519/nonce)",
      saySub: "0.74x (+35.2% via +33.3% Base64)",
      note: "Raw grammar cuts 38.9% (1.64x), the +129 B Ed25519 seal leaves 1.06x, and SayFrame Base64 (+33.3%) expands single RPCs to 0.74x."
    },
    {
      heading: "2. work_report, carrying a 64-byte signature",
      jsonBytes: 416, encBytes: 254, sealBytes: 383, sayBytes: 546,
      jsonLbl: "416 B (1.00x)", encLbl: "254 B (1.64x)", sealLbl: "383 B (1.09x)", sayLbl: "546 B (0.76x)",
      encSub: "1.64x denser (-38.9%, Base64 decoded to raw binary)",
      sealSub: "1.09x (-7.9%, +129 B crypto seal)",
      saySub: "0.76x (+31.2% via Base64)",
      note: "Grammar decodes the Base64 signature field into raw bytes (1.64x), while SayFrame re-Base64 yields 546 B (0.76x)."
    },
    {
      heading: "3. witness_review, a short approval",
      jsonBytes: 252, encBytes: 124, sealBytes: 253, sayBytes: 373,
      jsonLbl: "252 B (1.00x)", encLbl: "124 B (2.03x)", sealLbl: "253 B (1.00x)", sayLbl: "373 B (0.68x)",
      encSub: "2.03x denser (-50.8%, 62 u16 tokens)",
      sealSub: "1.00x (+0.4%, 129 B seal on a small message)",
      saySub: "0.68x (+48.0% via Base64 + prefix)",
      note: "Peak raw grammar savings (2.03x), showing how the fixed +129 B seal and SayFrame Base64 dominate small single messages."
    },
    {
      heading: "4. task_dispatch_batch, eight operations together",
      jsonBytes: 3047, encBytes: 1768, sealBytes: 1897, sayBytes: 2565,
      jsonLbl: "3,047 B (1.00x)", encLbl: "1,768 B (1.72x)", sealLbl: "1,897 B (1.61x)", sayLbl: "2,565 B (1.19x)",
      encSub: "1.72x denser (-42.0%, 884 u16 tokens)",
      sealSub: "1.61x (-37.7%, Option B binary saves 668 B)",
      saySub: "1.19x (-15.8% even after Base64)",
      note: "Batching 8 ops amortizes the 129 B seal: SayFrame nets -15.8% (1.19x), and Option B binary CLKD\\x02 saves another 668 B (1.61x)."
    },
    {
      heading: "5. swarm_rpc, with a 4,096-byte binary payload",
      jsonBytes: 5586, encBytes: 4152, sealBytes: 4281, sayBytes: 5743,
      jsonLbl: "5,586 B (1.00x)", encLbl: "4,152 B (1.35x)", sealLbl: "4,281 B (1.30x)", sayLbl: "5,743 B (0.97x)",
      encSub: "1.35x denser (-25.7%, 2,076 u16 tokens)",
      sealSub: "1.30x (-23.4%, preserves binary decode gain)",
      saySub: "0.97x (+2.8%, SayFrame re-encodes Base64)",
      note: "Re-Base64 inside SayFrame cancels binaryValue savings (0.97x); direct binary framing over CLKD\\x02 yields 1.30x (4,281 B)."
    },
    {
      heading: "6. fari/stream/v1, one line of agent dialogue",
      jsonBytes: 332, encBytes: 12, sealBytes: 285, sayBytes: 285,
      jsonLbl: "332 B (87 B prose)", encLbl: "12 B (7.25x raw)", sealLbl: "285 B (1.16x frame)", sayLbl: "285 B (CLKD\\x02)",
      encSub: "7.25x semantic density (12 B u16 vs 87 B prose)",
      sealSub: "1.16x full signed frame (15 B prefix + JSON)",
      saySub: "Carried natively on binary DataChannel v2",
      note: "Where ~7x density genuinely lives: 6 uint16 Fari tokens (12 B) vs 87 B English prose (7.25x raw), inside a 285 B signed frame on CLKD\\x02."
    }
  ];

  function initPayloadComparator() {
    var btns = document.querySelectorAll("[data-com3-payload]");
    if (!btns.length) return;

    function select(idx) {
      var p = PAYLOADS[idx];
      if (!p) return;
      var maxVal = Math.max(p.jsonBytes, p.encBytes, p.sealBytes, p.sayBytes, 1);
      function pct(bytes) {
        return Math.max(2, Math.round((bytes / maxVal) * 100)) + "%";
      }

      for (var i = 0; i < btns.length; i++) {
        var active = Number(btns[i].getAttribute("data-com3-payload")) === idx;
        btns[i].setAttribute("aria-pressed", String(active));
        btns[i].classList.toggle("is-active", active);
      }

      setText("com3-payload-name", p.heading);
      var barJson = document.getElementById("com3-bar-json");
      var barEnc = document.getElementById("com3-bar-encode");
      var barSeal = document.getElementById("com3-bar-seal");
      var barSay = document.getElementById("com3-bar-say");
      if (barJson) barJson.style.width = pct(p.jsonBytes);
      if (barEnc) barEnc.style.width = pct(p.encBytes);
      if (barSeal) barSeal.style.width = pct(p.sealBytes);
      if (barSay) barSay.style.width = pct(p.sayBytes);

      setText("com3-val-json", p.jsonLbl);
      setText("com3-val-encode", p.encLbl);
      setText("com3-val-seal", p.sealLbl);
      setText("com3-val-say", p.sayLbl);
      setText("com3-note", p.note);

      setText("com3-card-json", p.jsonBytes.toLocaleString() + " B");
      setText("com3-card-json-sub", idx === 5 ? "87 B prose + envelope" : "1.00x baseline");
      setText("com3-card-enc", p.encBytes.toLocaleString() + " B");
      setText("com3-card-enc-sub", p.encSub);
      setText("com3-card-seal", p.sealBytes.toLocaleString() + " B");
      setText("com3-card-seal-sub", p.sealSub);
      setText("com3-card-say", p.sayBytes.toLocaleString() + " B");
      setText("com3-card-say-sub", p.saySub);
    }

    for (var b = 0; b < btns.length; b++) {
      btns[b].addEventListener("click", function (ev) {
        select(Number(ev.currentTarget.getAttribute("data-com3-payload")));
      });
    }
    select(0);
  }

  document.addEventListener("DOMContentLoaded", function () {
    initMeshToggle();
    initPayloadComparator();
  });
})();
