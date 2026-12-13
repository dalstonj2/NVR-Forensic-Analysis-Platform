const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const elements = new Map();
const make = (id,text='') => elements.set(id,{textContent:text});
for (const id of ['ui-storage-used','ui-parser-state','ui-writeblock-state','ui-task-state','ui-task-support']) make(id);
make('dashboard-evidence-volume-num','0.00 GB');
make('badge-stream-parser-status','READY');
make('status-write-block-text','Hardware Write-Blocked');
make('acq-stat-status','IMAGING');
make('acq-progress-pct','0.00%');
make('acq-step-progress','');
let callback;
const manager = {};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../js/dashboard-presentation.js'),'utf8'), {
  document:{readyState:'complete',getElementById:id=>elements.get(id)},
  window:{EvidenceManager:manager},
  MutationObserver:class { constructor(fn){callback=fn;} observe(){} }
});
const text = id => elements.get(id).textContent;
assert.equal(text('ui-task-state'),'No active tasks','Hidden wizard placeholder must not be reported as an active task');
assert.equal(text('ui-storage-used'),'0.00 GB');
elements.get('dashboard-evidence-volume-num').textContent='12.00 GB'; callback();
assert.equal(text('ui-storage-used'),'12.00 GB');
manager.activeAcqTaskId='test-task'; callback();
assert.equal(text('ui-task-state'),'Acquisition: IMAGING');
elements.get('acq-stat-status').textContent='COMPLETED'; callback();
assert.equal(text('ui-task-state'),'No active tasks');
elements.get('badge-stream-parser-status').textContent='PARSING'; callback();
assert.equal(text('ui-task-state'),'Parser: PARSING');
elements.get('badge-stream-parser-status').textContent='ERROR'; callback();
assert.equal(text('ui-task-state'),'Parser: ERROR');
assert.equal(text('status-write-block-text'),'Hardware Write-Blocked','Source text stays unchanged');
assert.equal(text('acq-stat-status'),'COMPLETED','Source task state stays unchanged');
console.log('PASS: 9 dashboard presentation assertions; sources unchanged.');
