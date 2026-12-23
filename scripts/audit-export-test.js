// 独立导出回归：node scripts/audit-export-test.js
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { runExport } = require('../src/core/export/exporter');
const { readCapture } = require('../src/core/pcap/reader');

function frame(body, { tcp = false, fragment = false, port = 5060, reverse = false } = {}) {
  const payload = Buffer.from(body);
  const data = Buffer.alloc(34 + (tcp ? 20 : 8) + payload.length);
  data.writeUInt16BE(0x0800, 12); data[14] = 0x45;
  data.writeUInt16BE(data.length - 14, 16); data.writeUInt16BE(fragment ? 0x2000 : 0, 20);
  data[22] = 64; data[23] = tcp ? 6 : 17;
  data.set([10, 0, 0, reverse ? 2 : 1, 10, 0, 0, reverse ? 1 : 2], 26);
  data.writeUInt16BE(port, 34); data.writeUInt16BE(port, 36);
  if (tcp) data[46] = 0x50; else data.writeUInt16BE(payload.length + 8, 38);
  payload.copy(data, tcp ? 54 : 42);
  return data;
}

function pcap(frames) {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(65535, 16); hdr.writeUInt32LE(1, 20);
  return Buffer.concat([hdr, ...frames.flatMap((data, i) => {
    const rec = Buffer.alloc(16);
    rec.writeUInt32LE(i + 1); rec.writeUInt32LE(data.length, 8); rec.writeUInt32LE(data.length, 12);
    return [rec, data];
  })]);
}

async function main() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'mryuga-export-'));
  try {
    const uri = 'sips:13912345678@pbx;ext=87654321?x=12345678';
    const request = `INVITE ${uri} SIP/2.0`;
    const message = (id, line = request, field = 'Call-ID') => `${line}\r\n${field}: ${id}\r\nContent-Length: 0\r\n\r\n`;
    const a = message('A'), b = message('B', 'SIP/2.0 200 OK', 'i'), other = message('A-extra');
    const rtp = Buffer.alloc(13); rtp[0] = 0x80;
    const accepted = [frame(a), frame(b), frame(rtp, { port: 16000 })];
    const frames = [accepted[0], frame(other), accepted[1], frame(a + other), frame(a.replace('Content-Length:', 'i: A-extra\r\nContent-Length:')),
      frame(a.slice(0, -2)), frame(a.replace('Call-ID: A', 'X: missing')), frame(a, { fragment: true }),
      frame(a + other, { tcp: true }), frame(other, { port: 16000 }), accepted[2], frame(rtp, { port: 16000, reverse: true })];
    const filePath = path.join(dir, 'source.pcap');
    await fs.writeFile(filePath, pcap(frames));
    const analyzed = { filePath, calls: [{ callId: 'A', mergedLegs: ['A', 'B'] }],
      sdpEndpoints: [1, 2].map(n => ({ callId: 'B', ip: `10.0.0.${n}`, port: 16000 })),
      rtpStreams: [{ callId: 'B', key: '10.0.0.1:16000>10.0.0.2:16000', ssrc: 0, firstUs: 11e6, lastUs: 11e6 }],
      sipMsgs: [{ callId: 'A', kind: 'request', method: 'INVITE', startLine: request, fromUser: '13912345678', src: '10.0.0.1:5060', dst: '10.0.0.2:5060', tsUs: 1 },
        { callId: 'B', kind: 'response', status: 200, startLine: 'SIP/2.0 200 OK', tsUs: 3 },
        { callId: 'A-extra', kind: 'response', startLine: 'SIP/2.0 480 foreign', tsUs: 2 }] };
    async function output(type, maskUser) {
      const outPath = path.join(dir, `${type}-${maskUser}`);
      const [result] = await runExport(analyzed, 'A', [{ type, outPath }], { maskUser });
      assert.ok(result.ok, result.error);
      return outPath;
    }
    async function packets(expected) {
      const outPath = path.join(dir, 'filtered.pcapng');
      const [result] = await runExport(analyzed, 'A', [{ type: 'pcapng', outPath }], {});
      assert.ok(result.ok, result.error);
      const actual = [];
      for await (const p of readCapture(result.file.path)) actual.push(p.data);
      assert.deepEqual(actual, expected);
      return result.file.warning;
    }
    const existing = path.join(dir, 'existing.pcapng');
    await fs.writeFile(existing, 'preserve');
    const controller = new AbortController();
    const reader = require('../src/core/pcap/reader');
    reader.readCapture = async function* (...args) {
      for await (const pkt of readCapture(...args)) { yield pkt; controller.abort(); }
    };
    try {
      const [failed] = await runExport(analyzed, 'A', [{ type: 'pcapng', outPath: existing }], {}, null, controller.signal);
      assert.equal(failed.ok, false);
      assert.equal(await fs.readFile(existing, 'utf8'), 'preserve');
      assert.deepEqual((await fs.readdir(dir)).sort(), ['existing.pcapng', 'source.pcap']);
    } finally { reader.readCapture = readCapture; }
    const warning = await packets(accepted);
    for (const detail of ['仅导出 3 帧', 'TCP 1 帧', '1 帧（含可能的 IP 分片）', 'UDP 数据报 5 帧', '导出可能不完整']) assert.ok(warning.includes(detail), warning);
    const stream = analyzed.rtpStreams[0];
    const mediaFrame = (ssrc, seq) => {
      const packet = Buffer.from(rtp);
      packet.writeUInt32BE(ssrc, 8); packet.writeUInt16BE(seq, 2);
      return frame(packet, { port: 16000 });
    };
    const mediaFrames = [0, 0, 99, 0, 0].map((ssrc, i) => mediaFrame(ssrc, i));
    await fs.writeFile(filePath, pcap(mediaFrames));
    Object.assign(stream, { firstUs: 2e6, lastUs: 4e6 });
    await packets([mediaFrames[1], mediaFrames[3]]); // 仅保留窗口两端；排除窗内异源和窗外同源
    for (const invalid of [{ ssrc: undefined }, { firstUs: null }, { lastUs: Infinity }, { lastUs: 1e6 }]) {
      analyzed.rtpStreams = [{ ...stream, ...invalid }];
      await packets([]);
    }
    analyzed.rtpStreams = [stream, { ...stream, ssrc: 99, firstUs: 3e6, lastUs: 3e6 }];
    await packets([mediaFrames[1], mediaFrames[2], mediaFrames[3]]);
    analyzed.rtpStreams = [stream, { ...stream, callId: 'other', ssrc: 99 }];
    await packets([]); // 保留共享四元组的跨通话保守拒绝策略
    analyzed.rtpStreams = [stream];
    Object.assign(stream, { firstUs: 0, lastUs: 0 });
    const zeroCapture = pcap([mediaFrames[0]]);
    zeroCapture.writeUInt32LE(0, 24);
    await fs.writeFile(filePath, zeroCapture);
    await packets([mediaFrames[0]]); // SSRC 和时间均允许合法的零值
    Object.assign(stream, { firstUs: 3e6, lastUs: 3e6 });
    await fs.writeFile(filePath, pcap([...accepted, frame(other)]));
    assert.equal(await packets(accepted), null); // 可确认属于其他通话的 SIP 不算归属不明
    await fs.writeFile(filePath, pcap(Array(800).fill(accepted[2])));
    Object.assign(stream, { firstUs: 1e6, lastUs: 800e6 });
    const mediaProgress = [];
    const realNow = Date.now;
    let ms = 0;
    Date.now = () => ++ms;
    try {
      const { analyzeMedia } = require('../src/core/analysis/pipeline');
      await analyzeMedia(analyzed, 'B', p => { if (p.stage === 'media-collect') mediaProgress.push(ms); });
    } finally { Date.now = realNow; }
    assert.ok(mediaProgress.length >= 2);
    assert.ok(mediaProgress.slice(1).every((v, i) => v - mediaProgress[i] >= 200));
    Object.assign(stream, { firstUs: 1e6, lastUs: 1e6 });
    analyzed.sdpEndpoints.push({ callId: 'other', ip: '10.0.0.1', port: 16000 });
    await fs.writeFile(filePath, pcap([accepted[2]]));
    assert.match(await packets([]), /仅导出 0 帧.*SDP\/RTP.*UDP 数据报 1 帧/);
    analyzed.sdpEndpoints = [];
    assert.match(await packets([]), /仅导出 0 帧.*SDP\/RTP/);
    await fs.writeFile(filePath, pcap(frames));
    await packets(accepted.slice(0, 2));
    const masked = await fs.readFile(await output('report', true), 'utf8');
    for (const secret of ['13912345678', '87654321', '12345678', 'foreign']) assert.ok(!masked.includes(secret));
    assert.ok(masked.includes('INVITE **** SIP/2.0') && masked.includes('SIP/2.0 200 OK'));
    assert.ok((await fs.readFile(await output('report', false), 'utf8')).includes(request));
    console.log('导出隔离、合并腿与请求行遮蔽测试通过');
  } finally { await fs.rm(dir, { recursive: true, force: true }); }
}
main().catch(e => { console.error(e); process.exitCode = 1; });
