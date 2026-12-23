const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const cp = require('node:child_process');
const { EventEmitter } = require('node:events');
const handlers = {};
const ipcMain = { handle: (k, fn) => { handlers[k] = fn; } };
require.cache[require.resolve('electron')] = { loaded: true, exports: { ipcMain } };

function temp(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mryuga-test-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test('live preview serializes scans, reuses unchanged files and suppresses stopped snapshots', async t => {
  const root = temp(t);
  const child = Object.assign(new EventEmitter(), { stderr: new EventEmitter(), kill() {} });
  t.mock.method(cp, 'execSync', () => __filename);
  t.mock.method(cp, 'spawn', () => child);
  const timers = [], snapshots = [];
  t.mock.method(global, 'setTimeout', fn => { timers.push(fn); return 0; });
  let scans = 0, finish;
  t.mock.method(require('../src/core/pcap/reader'), 'readCapture', async function* () {
    scans++;
    await new Promise(resolve => { finish = resolve; });
  });
  require('../src/main/live').registerLiveIpc(ipcMain, (channel, snap) => {
    if (channel === 'live:snapshot') snapshots.push(snap);
  }, () => ({ id: 1, ac: new AbortController() }), () => {}, () => root);
  const { dir, jobId } = await handlers['live:start'](null, {});
  const file = path.join(dir, 'capture.pcapng');
  fs.writeFileSync(file, '1');
  const first = timers.shift()();
  assert.equal(scans, 1);
  assert.equal(timers.length, 0);
  finish(); await first;
  await timers.shift()();
  assert.equal(scans, 1);
  fs.appendFileSync(file, '2');
  const second = timers.shift()();
  assert.equal(scans, 2);
  child.emit('exit', 0);
  finish(); await second;
  assert.equal(snapshots.length, 2);
  assert.equal(timers.length, 0);
  await handlers['live:discard'](null, { jobId });
});

test('ASR reads outputs and removes only its own artifacts on success and failure', async t => {
  const root = temp(t);
  const localFile = path.join(root, 'source.wav');
  fs.writeFileSync(localFile, 'audio');
  fs.writeFileSync(path.join(root, 'settings.json'), JSON.stringify({ asrEnginePath: __filename, asrModelPath: __filename }));
  const cache = path.join(root, 'cache');
  fs.mkdirSync(cache);
  fs.writeFileSync(path.join(cache, 'other.txt'), 'keep');
  let code = 0;
  t.mock.method(cp, 'spawn', (_, args) => {
    const base = args[args.indexOf('-of') + 1];
    fs.writeFileSync(base + '.txt', 'text');
    fs.writeFileSync(base + '.json', JSON.stringify({ segments: [{ text: 'result' }] }));
    const child = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter() });
    setImmediate(() => child.emit('exit', code));
    return child;
  });
  require('../src/main/ipc').registerIpc({ getPath: () => root });
  const transcribe = () => handlers['asr:transcribe'](null, { localFile });
  assert.equal((await transcribe()).segments[0].text, 'result');
  assert.deepEqual(fs.readdirSync(cache), ['other.txt']);
  code = 1;
  assert.equal((await transcribe()).code, 'run');
  assert.deepEqual(fs.readdirSync(cache), ['other.txt']);
  assert.equal(fs.readFileSync(localFile, 'utf8'), 'audio');
});
