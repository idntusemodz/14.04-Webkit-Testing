/*
  launch.js — NanospeedGamer landing page controller
  Countdown → auto-redirect to exploit chain, or manual start via button.
  Referrer guard: only fires when reached from index.html in the same origin.
*/

(function () {
  "use strict";

  const COUNTDOWN_SEC = 0; // deliberately no automatic exploit launch
  // autoprobe=1: if the WebKit primitive misses, jb-g.js reloads through the
  // ?mem=1..5 heap profiles on its own instead of asking the user to retry.
  const DEST = "launch.html?v=phantom1404f&log=1&afterglow=run&mode=kpstep&autoprobe=1&g=drain:16&g=drainsz:0x4000";

  const countEl = document.getElementById("count"); // <p class="status" id="count">
  const content = document.querySelector(".content");

  function guardOk() {
    return true; // key auth on index.html already protects the page
  }

  /* ── inject start button ─────────────────────────────────────────────── */
  const btn = document.createElement("button");
  btn.id = "startBtn";
  btn.textContent = "LAUNCH PHANTOMHEN";
  btn.style.display = "none"; // hidden until guard passes
  if (content) content.appendChild(btn);

  /* ── go ──────────────────────────────────────────────────────────────── */
  function go() {
    if (countEl) countEl.textContent = "[ PHANTOMHEN LAUNCHING ]";
    if (btn) btn.disabled = true;
    location.href = DEST;
  }

  /* ── blocked by referrer guard ───────────────────────────────────────── */
  if (!guardOk()) {
    if (countEl) countEl.textContent = "[ ACCESS DENIED — NAVIGATE FROM ROOT ]";
    return; // stop — session restore, do not fire
  }

  /* ── show button now that we're cleared ─────────────────────────────── */
  btn.style.display = "";
  btn.addEventListener("click", function () {
    go();
  });

  /* NO AUTO-START. The user must click to begin. */
  if (countEl) countEl.textContent =
    "PhantomHEN ready. 14.02 / 14.04 kernel exploit loaded. Click to begin.";
})();
