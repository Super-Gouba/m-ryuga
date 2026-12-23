const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { readCapture, CHUNK } = require('../src/core/pcap/reader');

function block(type, length, fields = {}) {
  const buf = Buffer.alloc(length);
  buf.writeUInt32LE(type, 0);
  buf.writeUInt32LE(length, 4);
  buf.writeUInt32LE(length, length - 4);
  for (const [offset, value] of Object.entries(fields)) buf.writeUInt32LE(value, Number(offset));
  return buf;
}

const magic = 0x0a0d0d0a;
const bom = 0x1a2b3c4d;
const section = block(magic, 28, { 8: bom, 12: 1, 16: 0xffffffff, 20: 0xffffffff });
const iface = block(1, 20, { 8: 1, 12: 65535 });
const packet = block(6, 36, { 20: 3, 24: 3, 28: 0x030201 });

async function capture(t, parts) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'pcapng-reader-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'input.pcapng');
  await fs.writeFile(file, Buffer.concat(parts));
  return file;
}

test('合法未知块可跳过，完整块之后 EOF 正常结束', async (t) => {
  const file = await capture(t, [section, block(42, 12), iface, packet]);
  const reader = readCapture(file);
  assert.deepEqual((await reader.next()).value.data, Buffer.from([1, 2, 3]));
  assert.equal((await reader.next()).done, true);
});

for (const [suffix, reason] of [
  [section.subarray(0, 4), '块头不完整'],
  [packet.subarray(0, 35), '块不完整'],
  [block(magic, 28), '字节序'],
  [block(42, 12, { 4: 8 }), '块长度 8 无效'],
  [block(42, 12, { 4: 13 }), '块长度 13 无效'],
  [block(42, 12, { 4: CHUNK + 4 }), '超过读取上限'],
  [block(42, 12, { 8: 16 }), '首尾长度'],
  [block(magic, 24, { 8: bom }), 'SHB 长度不足'],
  [block(1, 16), 'IDB 长度不足'],
  [block(6, 28), 'EPB 长度不足'],
  [block(3, 12), 'SPB 长度不足'],
  [block(6, 32, { 8: 1 }), 'EPB 引用未知接口 1'],
  [block(6, 32, { 20: 1 }), 'EPB 捕获长度'],
  [block(3, 16, { 8: 1 }), 'SPB 捕获长度'],
  [Buffer.concat([section, block(3, 16)]), 'SPB 引用未知接口 0'],
]) {
  test(`已读出有效包后仍报告：${reason}`, async (t) => {
    const file = await capture(t, [section, iface, packet, suffix]);
    const reader = readCapture(file);
    assert.equal((await reader.next()).done, false);
    await assert.rejects(reader.next(), new RegExp(`PCAPNG.*${reason}`));
  });
}

test('取消后不再解析损坏的后续块', async (t) => {
  const file = await capture(t, [section, iface, packet, Buffer.alloc(1)]);
  const controller = new AbortController();
  const reader = readCapture(file, controller.signal);
  assert.equal((await reader.next()).done, false);
  controller.abort();
  assert.equal((await reader.next()).done, true);
});
