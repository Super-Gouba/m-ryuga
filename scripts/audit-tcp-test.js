const assert = require('assert');
const { CallAnalyzer } = require('../src/core/analysis/calls');
const { parseSip } = require('../src/core/sip/parser');

const body = 'v=0\r\ns=测试\r\nc=IN IP4 192.0.2.10\r\nm=audio 23000 RTP/AVP 0\r\n';
const headers = ['INVITE sip:b@example.com SIP/2.0', 'I: call', 'f: <sip:a@example.com>;tag=aa',
  'T: <sip:b@example.com>;tag=bb', 'v: SIP/2.0/TCP host;branch=first', 'Via: SIP/2.0/TCP next;branch=second',
  'M: <sip:a@host>', 'c: application/sdp', 's: subject', 'r: <sip:c@example.com>', 'b: <sip:a@example.com>', 'o: presence', 'x: 90'];
const response = Buffer.from('SIP/2.0 200 OK\r\nCall-ID: call\r\nFrom: <sip:a@example.com>\r\nTo: <sip:b@example.com>\r\nContent-Length: 0\r\n\r\n');
for (const lengthHeader of ['Content-Length', 'L']) {
  const head = Buffer.from([...headers, `${lengthHeader}: ${Buffer.byteLength(body)}`, '', ''].join('\r\n'));
  const invite = Buffer.concat([head, Buffer.from(body)]);
  const parsed = parseSip(invite);
  assert.deepStrictEqual([parsed.callId, parsed.from.user, parsed.to.user, parsed.fromTag, parsed.toTag,
    parsed.branch, parsed.contact, parsed.contentType, parsed.subject, parsed.referTo.uri, parsed.referredBy, parsed.event, parsed.sessionExpires],
  ['call', 'a', 'b', 'aa', 'bb', 'first', '<sip:a@host>', 'application/sdp', 'subject', 'sip:c@example.com', '<sip:a@example.com>', 'presence', '90']);
  const analyzer = new CallAnalyzer('tcp');
  const feed = payload => analyzer.feed(1, { proto: 'TCP', srcIp: '192.0.2.1', dstIp: '192.0.2.2', sport: 5060, dport: 5060, payload }, { off: 0, ifaceId: 0 });
  feed(head.subarray(0, -1));
  feed(invite.subarray(head.length - 1, -1));
  assert.strictEqual(analyzer.sipMsgs.length, 0);
  feed(Buffer.concat([invite.subarray(-1), response, response.subarray(0, 13)]));
  assert.deepStrictEqual(analyzer.sipMsgs.map(m => m.kind), ['request', 'response']);
  assert.strictEqual(analyzer.stats.sipPkts, 1);
  assert.strictEqual(analyzer.sipMsgs[0].body, Buffer.from(body).toString('latin1'));
  assert.deepStrictEqual(analyzer.sdpEndpoints.map(e => [e.callId, e.ip, e.port]), [['call', '192.0.2.10', 23000]]);
  feed(response.subarray(13));
  assert.deepStrictEqual(analyzer.sipMsgs.map(m => m.status), [0, 200, 200]);
}
console.log('TCP SIP 分帧及紧凑头域测试通过');
