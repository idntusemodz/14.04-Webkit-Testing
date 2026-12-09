(function () {
  "use strict";

  const COUNTDOWN_SEC = 0;
  const _p = new URLSearchParams(location.search);
  /* Cache keys (?v=) MUST move whenever any module changes: the console's
     browser serves stale copies under an unchanged URL, which is how a
     console can end up running an old chain that looks like a hang.
     attempts=12 for the normal launch: a WebKit-stage attempt costs nothing
     in the kernel (userland UAF only), and per the repo's own sizing note
     about one in three attempts lands, so 12 puts the miss chance well under
     0.1% while keeping a failed run's wait measured in minutes, not an hour.
     Tuning modes keep their long ceilings on purpose. */
  const DEST = _p.get("rwx") === "1"
    ? "launch2.html?v=rwxtest-12&log=1&afterglow=rwxtest&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x290000&g=bfly:0x60000&g=guard:0x50000&g=sep:0x10000&g=early:0x60000&g=pred:0x50000&g=final:0x80010&attempts=50#fw1404"
    : _p.get("sweep") === "1"
    ? "launch2.html?v=sweep-3&log=1&afterglow=run&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x290000&g=guard:0x50000&g=sep:0x10000&g=sweep:1&attempts=200#fw1404"
    /* hen184g-r53: normal launch now rotates the repo's own SWEEP_HOLE_CONFIGS
       (core.js, g=sweep:1) instead of repeating one pinned groom config.
       Live runs on 14.04 showed every attempt ending in
       AUTO-RETRY-SCHEDULED reason=normal-clone-miss/arrlen=65536 -- the same
       hole sizes retried 12 times, which reads as a hang at "RAM: checking".
       Sweep idx 0 IS the pinned baseline (bfly 0x60000 / early 0x60000 /
       final 0x80010 / pred default), so attempt 1 is unchanged; attempts 2+
       then walk the 25 configs the repo already catalogued for 14.04.
       attempts=26 covers all 25 exactly once. */
    : "launch2.html?v=hen184g-r53&log=1&afterglow=run&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x290000&g=bfly:0x60000&g=guard:0x50000&g=sep:0x10000&g=early:0x60000&g=pred:0x50000&g=final:0x80010&g=sweep:1&attempts=26#fw1404";

  const countEl = document.getElementById("count"); 
  const content = document.querySelector(".content");

  function guardOk() {
    return true; 
  }

  
  const btn = document.createElement("button");
  btn.id = "startBtn";
  btn.textContent = "LAUNCH PHANTOMHEN";
  btn.style.display = "none"; 
  if (content) content.appendChild(btn);

  
  function go() {
    if (countEl) countEl.textContent = "[ PHANTOMHEN LAUNCHING ]";
    if (btn) btn.disabled = true;
    location.href = DEST;
  }

  
  if (!guardOk()) {
    if (countEl) countEl.textContent = "[ ACCESS DENIED — NAVIGATE FROM ROOT ]";
    return; 
  }

  
  btn.style.display = "";
  btn.addEventListener("click", function () {
    go();
  });

  
  /* Firmware shown on the ready line is read from the console's user agent
     (same UA shape ps4_offsets.js parses). The old text was a hardcoded
     "14.02 kernel exploit loaded" left over from when the host was first
     built on 14.02 -- it claimed the wrong firmware on every other 14.0x
     console. If the UA is not a PS4 one, fall back to the 14.0x family. */
  const uaFw = (function () {
    const m = (navigator.userAgent || "").match(
      /PlayStation\s+4[\/ ](\d+)\.(\d+)/i,
    );
    return m ? m[1] + "." + m[2] : null;
  })();
  if (countEl) countEl.textContent =
    "PhantomHEN ready. FW " + (uaFw || "14.0x") +
    " exploit chain loaded. Click to begin.";
})();
