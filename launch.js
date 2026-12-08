(function () {
  "use strict";

  const COUNTDOWN_SEC = 0;
  const _p = new URLSearchParams(location.search);
  const DEST = _p.get("rwx") === "1"
    ? "launch2.html?v=rwxtest-11&log=1&afterglow=rwxtest&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x290000&g=bfly:0x60000&g=guard:0x50000&g=sep:0x10000&g=early:0x60000&g=pred:0x50000&g=final:0x80010&attempts=50#fw1404"
    : _p.get("sweep") === "1"
    ? "launch2.html?v=sweep-2&log=1&afterglow=run&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x290000&g=guard:0x50000&g=sep:0x10000&g=sweep:1&attempts=200#fw1404"
    : "launch2.html?v=hen184g-r51&log=1&afterglow=run&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x290000&g=bfly:0x60000&g=guard:0x50000&g=sep:0x10000&g=early:0x60000&g=pred:0x50000&g=final:0x80010&attempts=50#fw1404";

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

  
  if (countEl) countEl.textContent =
    "PhantomHEN ready. 14.02 kernel exploit loaded. Click to begin.";
})();
