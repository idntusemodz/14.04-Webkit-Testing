(function () {
  "use strict";

  const COUNTDOWN_SEC = 0; 
  const DEST = "launch.html?v=hen184-1402-v3&log=1&afterglow=run&mode=kpstep&g=drain:16&g=drainsz:0x4000&g=slots:8700000&g=slab:0x200000#fw1404";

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