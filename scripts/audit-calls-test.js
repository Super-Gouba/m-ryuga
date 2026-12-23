const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { CallAnalyzer, looksSipUdp } = require('../src/core/analysis/calls');
const { analyzeFile, callLadder } = require('../src/core/analysis/pipeline');

function sip(id, from, sdp = '', uri = 'sip:200@example.com') {
  return `INVITE ${uri} SIP/2.0\r\nFrom: <sip:${from}@example.com>;tag=x\r\nTo: <sip:200@example.com>\r\nCall-ID: ${id}\r\nCSeq: 1 INVITE\r\n${sdp ? 'Content-Type: application/sdp\r\n' : ''}Content-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`;
}
function feed(a, text, ts = 1000000) {
  a.feed(ts, { proto: 'UDP', srcIp: '192.0.2.1', sport: 5060, dstIp: '192.0.2.2', dport: 5060, payload: Buffer.from(text) }, { off: 0, ifaceId: 0 });
}

(async () => {
  const independent = new CallAnalyzer('x');
  feed(independent, sip('one', '100'));
  feed(independent, sip('two', '100'), 1000001);
  assert.strictEqual(independent.finalize().length, 2, '无 a 前缀的独立呼叫不能合并');
  const bothPrefixed = new CallAnalyzer('x');
  feed(bothPrefixed, sip('one', 'a100'));
  feed(bothPrefixed, sip('two', 'a100'), 1000001);
  assert.strictEqual(bothPrefixed.finalize().length, 2);

  const sdp = 'v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 20000 RTP/AVP 0\r\nc=IN IP4 10.0.0.2\r\nm=audio 20002 RTP/AVP 8\r\n';
  const mediaOnly = 'v=0\r\nm=audio 20004 RTP/AVP 0\r\nc=IN IP4 10.0.0.3\r\n';
  const analyzer = new CallAnalyzer('x');
  feed(analyzer, sip('sdp', '100', sdp));
  feed(analyzer, sip('media-only', '300', mediaOnly));
  assert.deepStrictEqual(analyzer.sdpEndpoints.map(e => [e.ip, e.port]), [['10.0.0.2', 20000], ['10.0.0.1', 20002], ['10.0.0.3', 20004]]);
  const rtp = Buffer.from([0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0xff]);
  analyzer.feed(1000002, { proto: 'UDP', srcIp: '198.51.100.1', sport: 6000, dstIp: '10.0.0.2', dport: 20000, payload: rtp }, { off: 0, ifaceId: 0 });
  assert.strictEqual([...analyzer.rtpStreams.values()][0].callId, 'sdp');

  const id6 = 'ipv6';
  const src = '2001:db8::2:16000', dst = '2001:db8::3:17000';
  const capture = {
    calls: [], sipMsgs: [{ callId: id6, kind: 'request', method: 'INVITE', src: '2001:db8::2:5060', dst: '2001:db8::1:5060' }],
    sdpEndpoints: [['2001:db8::1', 16000], ['2001:db8::2', 16000], ['fd00::3', 17000], ['fd00::3', 17000]].map(([ip, port]) => ({ callId: id6, ip, port })),
    rtpStreams: [{ callId: id6, key: `${src}>${dst}`, pktsCount: 1 }],
    _dtmfCache: { [id6]: [{ via: 'RFC2833/4733', digit: '5', src, dst }] }
  };
  const handlers = {};
  const pipeline = require('../src/core/analysis/pipeline');
  const electron = { ipcMain: { handle: (key, fn) => { handlers[key] = fn; } }, BrowserWindow: { getAllWindows: () => [] } };
  require.cache[require.resolve('electron')] = { loaded: true, exports: electron };
  pipeline.analyzeFile = async () => capture;
  require('../src/main/ipc').registerIpc({ getPath: () => os.tmpdir() });
  pipeline.analyzeFile = analyzeFile;
  const { fileId } = await handlers['analyze:start'](null, { filePath: __filename });
  const result = await handlers['call:ladder'](null, { fileId, callId: id6 });
  const [md] = result.media;
  assert.deepStrictEqual(result.actors.map(a => a.label), ['2001:db8::2:5060', '2001:db8::1:5060', dst]);
  assert.deepStrictEqual([md.src, md.dst, md.sdpSrc, md.sdpDst], [src, dst, src, 'fd00::3:17000']);
  assert.deepStrictEqual([result.dtmf[0].src, result.dtmf[0].dst], [src, dst]);
  const unknown = '2001:db8::4:16000';
  capture.rtpStreams[0].key = `${unknown}>${dst}`;
  assert.strictEqual(callLadder(capture, id6).media[0].sdpSrc, undefined, '同端口多地址不能猜测 SDP');

  const page = require.resolve('../src/renderer/pages/calls.jsx');
  const { code } = await require('vite').transformWithEsbuild(fs.readFileSync(page, 'utf8'), page, { format: 'cjs', jsx: 'transform' });
  const ui = new Function('require', 'module', `${code}\nreturn { idxOfActor, endpointParts, rtpAddressLines };`)(
    () => ({ registerPages() {}, t: key => key }), { exports: {} });
  assert.deepStrictEqual(ui.endpointParts('[2001:db8::2]:16000'), { host: '2001:db8::2', port: '16000' });
  assert.strictEqual(ui.idxOfActor(result.actors, '2001:db8::1:18000', -1), 1);
  assert.strictEqual(ui.idxOfActor(result.actors, unknown, -1), -1);
  assert.strictEqual(ui.rtpAddressLines(md), `mm.observed: ${src} → ${dst}\nSDP: ${src} → fd00::3:17000`);
  assert(!ui.rtpAddressLines({ src, dst, sdpSrc: src, sdpDst: dst }).includes('SDP:'));

  const long = sip('long', '100', '', `sip:${'1'.repeat(1000)}@example.com`);
  assert(looksSipUdp(Buffer.from(long)));
  const longAnalyzer = new CallAnalyzer('x');
  feed(longAnalyzer, long);
  assert.strictEqual(longAnalyzer.sipMsgs.length, 1);
  assert(!looksSipUdp(Buffer.from(`FAKE sip:${'1'.repeat(1000)}@example.com SIP/2.0\r\n`)));

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm-ryuga-audit-'));
  try {
    const file = path.join(tmp, 'calls.txt');
    const header = 'CALLFLOW|2026-01-01 10:00:00|out|192.0.2.1:5060|INVITE|192.0.2.2:5060|\r\n';
    fs.writeFileSync(file, `${header}${sip('master', '100')}\r\n${header}${sip('slave', 'a100', mediaOnly)}`);
    const analyzed = await analyzeFile(file, 'x');
    assert.strictEqual(analyzed.calls.length, 1);
    const id = analyzed.calls[0].callId;
    assert.deepStrictEqual(new Set(analyzed.calls[0].mergedLegs), new Set(['master', 'slave']));
    analyzed.rtpStreams.push({ key: '203.0.113.1:20004>203.0.113.2:20002', callId: id, pktsCount: 1, firstUs: 1, lastUs: 2 });
    const ladder = callLadder(analyzed, id);
    assert.deepStrictEqual(new Set(ladder.msgs.map(m => m.callId)), new Set(['master', 'slave']));
    assert.strictEqual(ladder.lanes.length, 2);
    assert.strictEqual(ladder.media[0].src, '203.0.113.1:20004');
    assert.strictEqual(ladder.media[0].dst, '203.0.113.2:20002');
    assert.strictEqual(ladder.media[0].sdpSrc, '10.0.0.3:20004');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log('audit-calls-test: 全部通过');
})().catch(err => { console.error(err); process.exitCode = 1; });
