/* Read-only dashboard presentation. No API calls, timers, source-state writes,
 * handler replacement, or changes to forensic/application behavior. */
(() => {
  "use strict";
  const read = id => document.getElementById(id)?.textContent.trim() || "";
  const write = (id, value) => {
    const node = document.getElementById(id);
    if (node && node.textContent !== value) node.textContent = value;
  };
  function sync() {
    write("ui-storage-used", read("dashboard-evidence-volume-num") || "Not reported");
    const parser = read("badge-stream-parser-status");
    write("ui-parser-state", parser || "Not reported");
    const block = read("status-write-block-text");
    write("ui-writeblock-state", /write.blocked/i.test(block) ? "Reported on" : (block || "Not reported"));
    // The hidden wizard initially contains the placeholder "IMAGING". Only
    // present it when the existing manager actually owns an acquisition task.
    const hasAcquisition = Boolean(window.EvidenceManager?.activeAcqTaskId);
    const acquisition = hasAcquisition ? read("acq-stat-status") : "";
    const active = /running|pending|queued|imaging|acquiring|processing|parsing/i;
    const failures = /failed|error/i;
    const task = active.test(acquisition) ? "Acquisition: " + acquisition
      : active.test(parser) ? "Parser: " + parser
      : failures.test(acquisition) ? "Acquisition: " + acquisition
      : failures.test(parser) ? "Parser: " + parser : "No active tasks";
    write("ui-task-state", task);
    write("ui-task-support", task === "No active tasks"
      ? "No active task reported in this session."
      : "Current session · " + (read("acq-progress-pct") || "see task details"));
  }
  function initialize() {
    const observer = new MutationObserver(sync);
    for (const id of ["dashboard-evidence-volume-num", "badge-stream-parser-status",
      "status-write-block-text", "acq-stat-status", "acq-progress-pct", "acq-step-progress"]) {
      const source = document.getElementById(id);
      if (source) observer.observe(source, { childList:true, characterData:true, subtree:true,
        attributes:true, attributeFilter:["style"] });
    }
    sync();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initialize, {once:true});
  else initialize();
})();
