const assert = require('node:assert/strict');
const { RtpStream } = require('../src/core/media/assembler');

function check(name, sequences, expected) {
  const stream = new RtpStream('test', 'A2B');
  sequences.forEach((seq, i) => stream.addRtp(i * 20000, { seq, ts: seq * 160, pt: 0 }));
  stream.finalize();
  assert.deepEqual([stream.lost, stream.outOfOrder, stream.duplicates], expected, name);
}

// 期望值依次为丢包、乱序、重复。
check('迟到包填补缺口', [100, 102, 101, 103], [0, 1, 0]);
check('部分补齐后仍有真实缺包', [100, 103, 101, 104], [1, 1, 0]);
check('相邻和非相邻重复不填补缺口', [100, 102, 102, 100, 103], [1, 0, 2]);
check('顺序回绕', [65534, 65535, 0, 1], [0, 0, 0]);
check('跨回绕迟到及重复', [65534, 1, 65535, 65535, 2], [1, 1, 1]);
check('完整周期后重用序号不是重复', Array.from({ length: 65537 }, (_, i) => i & 0xffff), [0, 0, 0]);
console.log('RTP 序列号统计：6 项测试通过');

const { CallAnalyzer } = require('../src/core/analysis/calls');
const { parseRtp, parseRtcp } = require('../src/core/rtp/parser');
const analyzer = new CallAnalyzer('classification');
function feed(payload) {
  analyzer.feed(analyzer.stats.totalPkts, { proto: 'UDP', sport: 20000, dport: 20002, srcIp: '192.0.2.1', dstIp: '192.0.2.2', payload }, {});
}
const sr = Buffer.alloc(28);
sr.set([0x80, 200, 0, 6]);
const compound = Buffer.concat([sr, Buffer.from('81ca00020000000101016100', 'hex')]);
const rr = Buffer.from('80c9000100000001', 'hex');
for (const packet of [compound, rr]) {
  assert.ok(parseRtcp(packet));
  assert.equal(parseRtp(packet), null);
  feed(packet);
}
assert.equal(analyzer.rtpStreams.size, 0);
assert.equal(parseRtcp(compound.subarray(0, -1)), null);
assert.equal(parseRtcp(Buffer.from('80c90000', 'hex')), null);
for (const marker of [0, 128]) {
  for (const pt of [0, 64, 72, 79, 95, 96, 101, 127]) {
    const packet = Buffer.alloc(16);
    packet.set([0x80, marker | pt, 0, 123]);
    assert.equal(parseRtcp(packet), null);
    assert.equal(parseRtp(packet).pt, pt);
    feed(packet);
  }
}
assert.deepEqual([analyzer.stats.rtpPkts, analyzer.stats.rtcpPkts, analyzer.stats.otherPkts], [16, 2, 0]);
assert.equal([...analyzer.rtpStreams.values()].reduce((n, s) => n + s.pkts.length, 0), 16);
console.log('RTP/RTCP 分类与媒体流计数测试通过');
