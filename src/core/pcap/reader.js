// M-Ryuga — 流式 pcap / pcapng 读取器（支持 1 GiB 大文件，不整载内存）
// 用法: for await (const { tsUs, data, ifaceId, link } of readCapture(filePath, { signal })) { ... }

const fs = require('fs');

const CHUNK = 8 * 1024 * 1024;

function isPcapMagic(m) {
  return m === 0xa1b2c3d4 || m === 0xd4c3b2a1 || m === 0xa1b23c4d || m === 0x4d3cb2a1;
}

/**
 * 头部 4 字节是否抓包容器（pcap / pcapng）。
 * 二进制抓包里常常原样带着 SIP 报文，按文本去嗅探会把它误判成文本日志。
 */
function isCaptureMagic(head) {
  if (!head || head.length < 4) return false;
  const m = head.readUInt32LE(0);
  return m === 0x0A0D0D0A || isPcapMagic(m);
}

/** 解析 PCAPNG 选项区 */
function parsePcapngOptions(buf, start, end, littleEndian) {
  const opts = {};
  const rd16 = (o) => littleEndian ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  let o = start;
  while (o + 4 <= end) {
    const code = rd16(o); o += 2;
    const len = rd16(o); o += 2;
    if (code === 0) break;
    if (o + len > end) break;
    if (code === 9 && len >= 1) { // if_tsresol
      const r = buf[o];
      opts.tsresol = (r & 0x80) ? Math.pow(2, r & 0x7f) : Math.pow(10, r & 0x7f);
    } else if (code === 2 && len >= 1) { // if_name
      opts.name = buf.slice(o, o + len).toString('utf8').replace(/\0+$/, '');
    } else if (code === 11 && len >= 8) { // if_hardware
      opts.hw = buf.slice(o, o + len).toString('utf8').replace(/\0+$/, '');
    }
    o += len;
    o += (4 - (o % 4)) % 4;
  }
  return opts;
}

async function* readPcapng(fh, signal) {
  const buf = Buffer.allocUnsafe(CHUNK);
  let bufStart = 0, bufEnd = 0, pos = 0;
  let littleEndian = true;
  let ifaces = [];

  const readMore = async () => {
    if (bufStart > 0) {
      buf.copy(buf, 0, bufStart, bufEnd);
      bufEnd -= bufStart; bufStart = 0;
    }
    if (bufEnd === CHUNK) return false;
    const { bytesRead } = await fh.read(buf, bufEnd, CHUNK - bufEnd, pos);
    pos += bytesRead; bufEnd += bytesRead;
    return bytesRead > 0;
  };

  while (true) {
    if (signal?.aborted) return;
    const offset = pos - (bufEnd - bufStart);
    const invalid = (reason) => new Error(`PCAPNG 块错误（字节偏移 ${offset}）：${reason}`);
    while (bufEnd - bufStart < 12) {
      const more = await readMore();
      if (signal?.aborted) return;
      if (!more) {
        if (bufEnd === bufStart && offset > 0) return;
        throw invalid('块头不完整');
      }
    }
    if (buf.readUInt32BE(bufStart) === 0x0A0D0D0A) {
      const bom = buf.readUInt32BE(bufStart + 8);
      if (bom !== 0x1A2B3C4D && bom !== 0x4D3C2B1A) throw invalid('SHB 字节序标记无效');
      littleEndian = bom === 0x4D3C2B1A;
    }
    const rd32 = (o) => littleEndian ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
    const bt = rd32(bufStart), blen = rd32(bufStart + 4);
    if (blen < 12 || blen % 4 !== 0) throw invalid(`块长度 ${blen} 无效`);
    if (blen > CHUNK) throw invalid(`块长度 ${blen} 超过读取上限 ${CHUNK}`);
    while (bufEnd - bufStart < blen) {
      const more = await readMore();
      if (signal?.aborted) return;
      if (!more) throw invalid(`块不完整：声明 ${blen} 字节，实际 ${bufEnd - bufStart} 字节`);
    }
    // 补读可能把当前块搬到缓冲区开头，此后才能固定块偏移。
    const p = bufStart;
    if (rd32(p + blen - 4) !== blen) throw invalid('块首尾长度不一致');
    bufStart += blen;

    if (bt === 0x0A0D0D0A) { // SHB
      if (blen < 28) throw invalid('SHB 长度不足');
      ifaces = [];
    } else if (bt === 1) { // IDB
      if (blen < 20) throw invalid('IDB 长度不足');
      const link = littleEndian ? buf.readUInt16LE(p + 8) : buf.readUInt16BE(p + 8);
      const opts = parsePcapngOptions(buf, p + 16, p + blen - 4, littleEndian);
      ifaces.push({ link, snaplen: rd32(p + 12), name: opts.name || `if${ifaces.length}`, tsresol: opts.tsresol || 1e6 });
    } else if (bt === 6) { // EPB
      if (blen < 32) throw invalid('EPB 长度不足');
      const ifaceId = rd32(p + 8), iface = ifaces[ifaceId];
      const capLen = rd32(p + 20);
      if (!iface) throw invalid(`EPB 引用未知接口 ${ifaceId}`);
      if (capLen > blen - 32) throw invalid('EPB 捕获长度超出块边界');
      const tsUs = (rd32(p + 12) * 4294967296 + rd32(p + 16)) * (1e6 / iface.tsresol);
      const data = Buffer.from(buf.subarray(p + 28, p + 28 + capLen));
      yield { tsUs, data, ifaceId, link: iface.link, ifaceName: iface.name };
    } else if (bt === 3) { // SPB
      const iface = ifaces[0];
      if (blen < 16) throw invalid('SPB 长度不足');
      if (!iface) throw invalid('SPB 引用未知接口 0');
      const origLen = rd32(p + 8);
      const capLen = Math.min(origLen, iface.snaplen || origLen);
      if (Math.ceil(capLen / 4) * 4 !== blen - 16) throw invalid('SPB 捕获长度与块长度不符');
      const data = Buffer.from(buf.subarray(p + 12, p + 12 + capLen));
      yield { tsUs: 0, data, ifaceId: 0, link: iface.link, ifaceName: iface.name };
    }
  }
}

async function* readPcap(fh, signal) {
  const buf = Buffer.allocUnsafe(CHUNK);
  let bufStart = 0, bufEnd = 0, pos = 0;
  let littleEndian = true, nano = false, link = 1;

  const readMore = async () => {
    if (bufStart > 0) {
      buf.copy(buf, 0, bufStart, bufEnd);
      bufEnd -= bufStart; bufStart = 0;
    }
    if (bufEnd === CHUNK) return false;
    const { bytesRead } = await fh.read(buf, bufEnd, CHUNK - bufEnd, pos);
    pos += bytesRead; bufEnd += bytesRead;
    return bytesRead > 0;
  };

  while (bufEnd - bufStart < 24) { if (!(await readMore())) return; }
  const magic = buf.readUInt32LE(0);
  if (magic === 0xa1b2c3d4) { littleEndian = true; nano = false; }
  else if (magic === 0xd4c3b2a1) { littleEndian = false; nano = false; }
  else if (magic === 0xa1b23c4d) { littleEndian = true; nano = true; }
  else if (magic === 0x4d3cb2a1) { littleEndian = false; nano = true; }
  else return;
  link = littleEndian ? buf.readUInt16LE(20) : buf.readUInt16BE(20);
  bufStart = 24;

  const rd32 = (o) => littleEndian ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  while (true) {
    if (signal?.aborted) return;
    while (bufEnd - bufStart < 16) { if (!(await readMore())) return; }
    const tsSec = rd32(bufStart);
    let frac = rd32(bufStart + 4);
    if (nano) frac = Math.floor(frac / 1000);
    const capLen = rd32(bufStart + 8);
    if (capLen === 0 || capLen > CHUNK - 64) return; // 损坏保护
    while (bufEnd - bufStart < 16 + capLen) {
      if (!(await readMore())) { if (bufEnd - bufStart < 16 + capLen) return; break; }
    }
    const data = Buffer.from(buf.slice(bufStart + 16, bufStart + 16 + Math.min(capLen, bufEnd - bufStart - 16)));
    yield { tsUs: tsSec * 1e6 + frac, data, ifaceId: 0, link, ifaceName: 'eth0' };
    bufStart += 16 + capLen;
    if (bufStart >= bufEnd && !data.length) return;
  }
}

/** 统一入口：按 magic 自动分派 */
async function* readCapture(filePath, signal) {
  const fh = await fs.promises.open(filePath, 'r');
  try {
    const head = Buffer.alloc(4);
    await fh.read(head, 0, 4, 0);
    const m = head.readUInt32LE(0);
    if (m === 0x0A0D0D0A) yield* readPcapng(fh, signal);
    else if (isPcapMagic(m)) yield* readPcap(fh, signal);
    else throw new Error('不是有效的 PCAP / PCAPNG 文件');
  } finally {
    await fh.close().catch(() => {});
  }
}

/** 格式嗅探 */
async function sniffFormat(filePath) {
  let fh;
  try {
    fh = await fs.promises.open(filePath, 'r');
    const buf = Buffer.alloc(4096);
    const { bytesRead } = await fh.read(buf, 0, 4096, 0);
    if (bytesRead >= 4) {
      if (isCaptureMagic(buf)) return { ok: true, format: buf.readUInt32LE(0) === 0x0A0D0D0A ? 'pcapng' : 'pcap' };
    }
    // 文本信令日志（VOS CALLFLOW / 纯 SIP 文本）
    const { looksLikeTextSip } = require('../parse/textlog');
    if (looksLikeTextSip(buf.slice(0, bytesRead).toString('utf8'))) return { ok: true, format: 'text' };
    return { ok: false, error: '不是有效的 PCAP / PCAPNG 文件，也未检测到 SIP 文本日志' };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  } finally { if (fh) await fh.close().catch(() => {}); }
}

module.exports = { readCapture, sniffFormat, isCaptureMagic, CHUNK };
