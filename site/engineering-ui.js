// Interactive blueprint plate controllers for /engineering.html
// Handles DWG CAT-COM-002 Relay B congestion simulation and DWG CAT-COM-003 byte density comparator.
(function () {
  "use strict";

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  /* DWG CAT-COM-002 Interactive Congestion Toggle */
  function initMeshToggle() {
    var btn = document.getElementById("com2-congest-toggle");
    if (!btn) return;
    var congested = false;

    function apply() {
      btn.setAttribute("aria-pressed", String(congested));
      btn.textContent = congested ? "Restore Healthy Relay B" : "Simulate Congestion on Relay B";

      var boxA = document.getElementById("com2-box-a");
      var boxB = document.getElementById("com2-box-b");
      var boxC = document.getElementById("com2-box-c");
      var wireA = document.getElementById("com2-wire-a");
      var wireB = document.getElementById("com2-wire-b");
      var wireC = document.getElementById("com2-wire-c");
      var arc = document.getElementById("com2-reroute-arc");

      if (congested) {
        setText("com2-mesh-status", "STATE: RELAY B CONGESTED -> AIMD cwnd 1.0 (x0.5) · HEDGED TO LANES A & C");
        if (boxB) boxB.setAttribute("class", "bp-box-congested");
        if (boxA) boxA.setAttribute("class", "bp-box-rerouted");
        if (boxC) boxC.setAttribute("class", "bp-box-rerouted");
        if (wireB) wireB.setAttribute("class", "bp-wire-congested");
        if (wireA) wireA.setAttribute("class", "bp-wire-boosted bp-flow");
        if (wireC) wireC.setAttribute("class", "bp-wire-boosted bp-flow");
        if (arc) arc.style.display = "block";

        setText("com2-txt-a1", "SRTT: 42ms · cwnd: 22.0 (+hedge) · health: 1.00");
        setText("com2-txt-a2", "STATUS: ABSORBING STALLED CHUNKS (PRIMARY)");
        setText("com2-txt-b1", "SRTT: 620ms · cwnd: 1.0 (AIMD x0.5) · stall=0.5");
        setText("com2-txt-b2", "STATUS: CONGESTED -> 2x SRTT HEDGE TRIGGERED");
        setText("com2-txt-c1", "SRTT: 49ms · cwnd: 20.0 (+tail steal) · health: 1.00");
        setText("com2-txt-c2", "STATUS: REROUTED + TAIL-PACKET STEALING");
      } else {
        setText("com2-mesh-status", "STATE: HEALTHY MESH · 3 LANES BALANCED (SRTT 42-51ms)");
        if (boxA) boxA.setAttribute("class", "bp-box-filled");
        if (boxB) boxB.setAttribute("class", "bp-box-filled");
        if (boxC) boxC.setAttribute("class", "bp-box-filled");
        if (wireA) wireA.setAttribute("class", "bp-wire-nc bp-flow");
        if (wireB) wireB.setAttribute("class", "bp-wire-cl bp-flow");
        if (wireC) wireC.setAttribute("class", "bp-wire-cl bp-flow");
        if (arc) arc.style.display = "none";

        setText("com2-txt-a1", "SRTT: 42ms · cwnd: 16.0 · health: 1.00");
        setText("com2-txt-a2", "STATUS: ACTIVE STRIPING");
        setText("com2-txt-b1", "SRTT: 48ms · cwnd: 16.0 · health: 1.00");
        setText("com2-txt-b2", "STATUS: ACTIVE STRIPING");
        setText("com2-txt-c1", "SRTT: 51ms · cwnd: 12.0 · health: 1.00");
        setText("com2-txt-c2", "STATUS: ACTIVE STRIPING");
      }
    }

    btn.addEventListener("click", function () {
      congested = !congested;
      apply();
    });
  }

  /* DWG CAT-COM-003 Interactive 6-Payload Byte Density Comparator */
  var PAYLOADS = [
    {
      heading: "SAMPLE 1: TASK_DISPATCH (SINGLE RPC)",
      jsonBytes: 386, encBytes: 236, sealBytes: 365, sayBytes: 522,
      jsonLbl: "386 B (1.00x)", encLbl: "236 B (1.64x)", sealLbl: "365 B (1.06x)", sayLbl: "522 B (0.74x)",
      encSub: "1.64x denser (-38.9% · 118 u16 tokens)",
      sealSub: "1.06x (-5.4% · +129 B Ed25519/nonce)",
      saySub: "0.74x (+35.2% via +33.3% Base64)",
      note: "Raw grammar cuts 38.9% (1.64x), +129 B Ed25519 seal leaves 1.06x, and SayFrame Base64 (+33.3%) expands single RPCs to 0.74x."
    },
    {
      heading: "SAMPLE 2: WORK_REPORT (WITH 64B ED25519 SIG)",
      jsonBytes: 416, encBytes: 254, sealBytes: 383, sayBytes: 546,
      jsonLbl: "416 B (1.00x)", encLbl: "254 B (1.64x)", sealLbl: "383 B (1.09x)", sayLbl: "546 B (0.76x)",
      encSub: "1.64x denser (-38.9% · Base64->raw binaryValue=7)",
      sealSub: "1.09x (-7.9% · +129 B crypto)",
      saySub: "0.76x (+31.2% via Base64)",
      note: "Grammar decodes Base64 signature field to raw bytes (1.64x), while SayFrame re-Base64 yields 546 B (0.76x)."
    },
    {
      heading: "SAMPLE 3: WITNESS_REVIEW (SMALL APPROVAL)",
      jsonBytes: 252, encBytes: 124, sealBytes: 253, sayBytes: 373,
      jsonLbl: "252 B (1.00x)", encLbl: "124 B (2.03x)", sealLbl: "253 B (1.00x)", sayLbl: "373 B (0.68x)",
      encSub: "2.03x denser (-50.8% · 62 u16 tokens)",
      sealSub: "1.00x (+0.4% · 129 B fixed seal on small msg)",
      saySub: "0.68x (+48.0% via Base64 + prefix)",
      note: "Peak raw grammar compaction (2.03x), showing how fixed +129 B crypto and SayFrame Base64 dominate tiny single messages."
    },
    {
      heading: "SAMPLE 4: TASK_DISPATCH_BATCH (8 OPS BATCHED)",
      jsonBytes: 3047, encBytes: 1768, sealBytes: 1897, sayBytes: 2565,
      jsonLbl: "3,047 B (1.00x)", encLbl: "1,768 B (1.72x)", sealLbl: "1,897 B (1.61x)", sayLbl: "2,565 B (1.19x)",
      encSub: "1.72x denser (-42.0% · 884 u16 tokens)",
      sealSub: "1.61x (-37.7% · Option B binary saves 668 B)",
      saySub: "1.19x (-15.8% even after Base64!)",
      note: "Batching 8 ops amortizes the 129 B seal: SayFrame nets -15.8% (1.19x), and Option B binary CLKD\\x02 saves another 668 B (1.61x)."
    },
    {
      heading: "SAMPLE 5: SWARM_RPC (4,096 B BINARY PAYLOAD)",
      jsonBytes: 5586, encBytes: 4152, sealBytes: 4281, sayBytes: 5743,
      jsonLbl: "5,586 B (1.00x)", encLbl: "4,152 B (1.35x)", sealLbl: "4,281 B (1.30x)", sayLbl: "5,743 B (0.97x)",
      encSub: "1.35x denser (-25.7% · 2,076 u16 tokens)",
      sealSub: "1.30x (-23.4% · preserves binary decode gain)",
      saySub: "0.97x (+2.8% · SayFrame re-encodes Base64)",
      note: "Re-Base64 inside SayFrame cancels binaryValue=7 savings (0.97x); direct binary framing over CLKD\\x02 yields 1.30x (4,281 B)."
    },
    {
      heading: "SAMPLE 6: FARI/STREAM/V1 SYMBOLIC UTTERANCE",
      jsonBytes: 332, encBytes: 12, sealBytes: 285, sayBytes: 285,
      jsonLbl: "332 B (87B prose)", encLbl: "12 B (7.25x raw)", sealLbl: "285 B (1.16x frame)", sayLbl: "285 B (CLKD\\x02)",
      encSub: "7.25x semantic density (12 B u16 vs 87 B prose)",
      sealSub: "1.16x full signed frame (15 B pfx + JSON)",
      saySub: "Carried natively on binary DataChannel v2",
      note: "Where ~7x density genuinely lives: 6 uint16 Fari tokens (12 B) vs 87 B English prose (7.25x raw), inside 285 B signed frame on CLKD\\x02."
    }
  ];

  function initPayloadComparator() {
    var btns = document.querySelectorAll("[data-com3-payload]");
    if (!btns.length) return;

    function select(idx) {
      var p = PAYLOADS[idx];
      if (!p) return;
      var maxVal = Math.max(p.jsonBytes, p.encBytes, p.sealBytes, p.sayBytes, 1);
      function barWidth(bytes) {
        return Math.max(4, Math.round((bytes / maxVal) * 520));
      }

      for (var i = 0; i < btns.length; i++) {
        var active = Number(btns[i].getAttribute("data-com3-payload")) === idx;
        btns[i].setAttribute("aria-pressed", String(active));
        btns[i].classList.toggle("is-active", active);
      }

      setText("com3-svg-payload-name", p.heading);
      var barJson = document.getElementById("com3-bar-json");
      var barEnc = document.getElementById("com3-bar-encode");
      var barSeal = document.getElementById("com3-bar-seal");
      var barSay = document.getElementById("com3-bar-say");
      if (barJson) barJson.setAttribute("width", String(barWidth(p.jsonBytes)));
      if (barEnc) barEnc.setAttribute("width", String(barWidth(p.encBytes)));
      if (barSeal) barSeal.setAttribute("width", String(barWidth(p.sealBytes)));
      if (barSay) barSay.setAttribute("width", String(barWidth(p.sayBytes)));

      setText("com3-val-json", p.jsonLbl);
      setText("com3-val-encode", p.encLbl);
      setText("com3-val-seal", p.sealLbl);
      setText("com3-val-say", p.sayLbl);
      setText("com3-svg-note", p.note);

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
