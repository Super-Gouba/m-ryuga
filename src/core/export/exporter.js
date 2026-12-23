// M-Ryuga — 导出中心（要求③）：原始关联 PCAPNG、分方向 WAV、HTML 报告
// 单项失败后继续导出其余内容并列出结果；号码 / IP 分别可选遮蔽

const fs = require('fs');
const path = require('path');
const { assembleStream, encodeWav } = require('../media/assembler');
const { fmtT } = require('../analysis/diagnose');
const { analyzeMedia, indexRtpSources, matchRtpWindow } = require('../analysis/pipeline');

/** 遮蔽工具：号码遮蔽（保留后 4 位）、IP 遮蔽（保留前 2 段） */
function maskUser(u, on) {
  if (!on || !u) return u;
  const s = String(u);
  if (s.length <= 4) return '****';
  return '*'.repeat(Math.max(0, s.length - 4)) + s.slice(-4);
}
function maskIp(ip, on) {
  if (!on || !ip) return ip;
  const parts = String(ip).split('.');
  if (parts.length !== 4) return ip;
  return `${parts[0]}.${parts[1]}.*.*`;
}

/**
 * 导出单项执行器。items: [{ type: 'pcapng'|'wav'|'report', ... }]
 * 返回 results: [{ type, file, ok, error }]
 */
async function runExport(analyzed, callId, items, opts, onItem, signal) {
  const results = [];
  for (const item of items) {
    if (signal?.aborted) break;
    try {
      let file = null;
      if (analyzed.isTextLog && (item.type === 'pcapng' || item.type === 'wav')) {
        throw new Error('文本信令日志不含原始报文 / 媒体，仅支持导出 HTML 报告');
      }
      if (item.type === 'pcapng') file = await exportPcapng(analyzed, callId, item.outPath, signal);
      else if (item.type === 'wav') file = await exportWavs(analyzed, callId, item.outPath, opts, signal);
      else if (item.type === 'report') file = await exportReport(analyzed, callId, item.outPath, opts, signal);
      results.push({ type: item.type, file, ok: true });
    } catch (e) {
      results.push({ type: item.type, file: null, ok: false, error: String(e.message || e) });
    }
    onItem?.(results[results.length - 1], results.length, items.length);
  }
  return results;
}

function legIds(analyzed, callId) {
  const call = analyzed.calls?.find(c => c.callId === callId);
  return new Set([callId, ...(call?.mergedLegs || [])].filter(Boolean));
}

// 不从 TCP 片段或 IP 分片推测归属。原样写帧，故也不能忽略 UDP 尾随字节。
function completeDatagram(pkt, dec) {
  if (pkt.link !== 1 || dec.proto !== 'UDP' || dec.udpLen !== dec.payload.length + 8) return false;
  const data = pkt.data;
  const l4 = dec.payload.byteOffset - data.byteOffset - 8;
  let ip = 14;
  let type = data.readUInt16BE(12);
  while ((type === 0x8100 || type === 0x88a8) && ip + 4 <= l4) {
    type = data.readUInt16BE(ip + 2); ip += 4;
  }
  if (type === 0x86dd) return dec.ipVersion === 6 && l4 === ip + 40 && data.readUInt16BE(ip + 4) === dec.udpLen;
  return type === 0x0800 && dec.ipVersion === 4 && l4 >= ip + 20 &&
    !(data.readUInt16BE(ip + 6) & 0x3fff);
}

// 宽松 SIP 解析适合分析，但原包导出还须确认唯一 Call-ID 和完整消息边界。
function datagramCallId(payload) {
  if (!payload.length || !((payload[0] | 32) >= 97 && (payload[0] | 32) <= 122)) return false;
  const { parseSip } = require('../sip/parser');
  const msg = parseSip(payload);
  if (!msg?.callId || msg.body == null) return false;
  const head = payload.subarray(0, payload.length - msg.body.length).toString('latin1').trimEnd().split(/\r?\n/);
  if (head.slice(1).some(line => !/^[\w.!%*+`'~-]+[ \t]*:/.test(line))) return false;
  const headers = msg.hdrs;
  if (headers.filter(([k]) => /^(call-id|i)$/i.test(k)).length !== 1) return false;
  const lengths = headers.filter(([k]) => /^(content-length|l)$/i.test(k));
  const complete = lengths.length ? lengths.length === 1 && /^\d+$/.test(lengths[0][1]) && Number(lengths[0][1]) === msg.body.length : msg.body.length === 0;
  return complete && msg.callId;
}

/** 只写入能独立判定归属的 SIP 数据报和有明确 SDP 归属的定向 RTP。 */
async function exportPcapng(analyzed, callId, outPath, signal) {
  const ids = legIds(analyzed, callId);
  const sourcesByFlow = indexRtpSources(analyzed.rtpStreams);
  const endpoints = new Map();
  for (const ep of analyzed.sdpEndpoints || []) {
    const addr = `${ep.ip}:${ep.port}`;
    if (!endpoints.has(addr)) endpoints.set(addr, []);
    endpoints.get(addr).push(ep);
  }
  function confirmed(key, t) {
    return key.split('>').every(addr => {
      const active = endpoints.get(addr)?.filter(ep => (ep.tsUs ?? -Infinity) <= t && t < (ep.endUs ?? Infinity));
      return active?.length && active.every(ep => ids.has(ep.callId));
    });
  }
  const foreignByFlow = new Map();
  for (const s of analyzed.rtpStreams) if (!ids.has(s.callId)) {
    if (!foreignByFlow.has(s.key)) foreignByFlow.set(s.key, []);
    foreignByFlow.get(s.key).push(s);
  }
  const { parseRtp } = require('../rtp/parser');
  const { readCapture } = require('../pcap/reader');
  const { decodePacket } = require('../pcap/packets');

  // PCAPNG 写出（EPB 块，简化 SHB+IDB）
  let count = 0, t0 = null, t1 = null;
  let tcp = 0, unverified = 0, udp = 0;
  async function* blocks() {
    // SHB
    const shb = Buffer.alloc(28);
    shb.writeUInt32LE(0x0A0D0D0A, 0); shb.writeUInt32LE(28, 4);
    shb.writeUInt32LE(0x1A2B3C4D, 8);
    shb.writeUInt16LE(1, 12); shb.writeUInt16LE(0, 14);
    shb.writeBigInt64LE(-1n, 16); shb.writeUInt32LE(28, 24);
    yield shb;
    // IDB（Ethernet）
    const idb = Buffer.alloc(20);
    idb.writeUInt32LE(0x00000001, 0);
    idb.writeUInt32LE(20, 4);
    idb.writeUInt16LE(1, 8);
    idb.writeUInt16LE(0, 10);
    idb.writeUInt32LE(0x40000, 12);
    idb.writeUInt32LE(20, 16);
    yield idb;
    for await (const pkt of readCapture(analyzed.filePath, signal)) {
      if (signal?.aborted) break;
      const dec = decodePacket(pkt.data, pkt.link);
      if (!dec || !completeDatagram(pkt, dec)) {
        if (dec?.proto === 'TCP') tcp++;
        else unverified++;
        continue;
      }
      const key = `${dec.srcIp}:${dec.sport}>${dec.dstIp}:${dec.dport}`;
      const sources = sourcesByFlow.get(key);
      const rtp = sources && !(dec.payload[1] >= 192 && dec.payload[1] <= 223) && parseRtp(dec.payload);
      const stream = rtp && matchRtpWindow(sources, rtp.ssrc, pkt.tsUs, ids);
      const conflict = stream && foreignByFlow.get(key)?.some(s => !(pkt.tsUs < s.firstUs || pkt.tsUs > s.lastUs));
      if (!(stream && !conflict && confirmed(key, pkt.tsUs))) {
        const id = datagramCallId(dec.payload);
        if (!id) udp++;
        if (!ids.has(id)) continue;
      }
      // EPB
      if (t0 === null) t0 = pkt.tsUs;
      t1 = pkt.tsUs;
      const ts = Math.round(pkt.tsUs); // 1e-6 res
      const tsHigh = Math.floor(ts / 4294967296), tsLow = ts >>> 0;
      const capLen = pkt.data.length;
      const pad = (4 - (capLen % 4)) % 4;
      const total = 32 + capLen + pad;
      const blk = Buffer.alloc(total);
      blk.writeUInt32LE(0x00000006, 0); blk.writeUInt32LE(total, 4);
      blk.writeUInt32LE(0, 8); // iface 0
      blk.writeUInt32LE(tsHigh, 12); blk.writeUInt32LE(tsLow, 16);
      blk.writeUInt32LE(capLen, 20); blk.writeUInt32LE(capLen, 24);
      pkt.data.copy(blk, 28);
      blk.writeUInt32LE(total, total - 4);
      yield blk;
      count++;
    }
  }
  const stage = await fs.promises.mkdtemp(path.join(path.dirname(outPath), '.mryuga-export-'));
  const tmp = path.join(stage, 'capture');
  try {
    const { pipeline } = require('stream/promises');
    await pipeline(blocks(), fs.createWriteStream(tmp, { flags: 'wx', mode: 0o600 }), { signal: signal ?? undefined });
    signal?.throwIfAborted();
    await fs.promises.rename(tmp, outPath);
  } finally {
    await fs.promises.rm(stage, { recursive: true, force: true });
  }
  const skipped = [];
  if (tcp) skipped.push(`TCP ${tcp} 帧（不重组）`);
  if (unverified) skipped.push(`未确认是完整以太网 UDP 数据报的 ${unverified} 帧（含可能的 IP 分片）`);
  if (udp) skipped.push(`未确认 SIP 归属或未通过 SDP/RTP 匹配的 UDP 数据报 ${udp} 帧`);
  const warning = skipped.length ? `仅导出 ${count} 帧。原抓包中另有以下数据未写入：${skipped.join('；')}。无法确定其中多少属于所选通话，导出可能不完整。` : null;
  return { path: outPath, packets: count, tStart: t0, tEnd: t1, warning };
}

/** 分方向 WAV 导出：a（主叫→被叫 采集方向）/ b；混合 mono 可选 */
async function exportWavs(analyzed, callId, outDir, opts, signal) {
  await fs.promises.mkdir(outDir, { recursive: true });
  const media = await analyzeMedia(analyzed, callId, null, signal);
  const out = [];
  const base = sanitizeName(callId);
  if (media.streams.a?.pcm) {
    const f = path.join(outDir, `${base}_主叫方向.wav`);
    await fs.promises.writeFile(f, encodeWav(media.streams.a.pcm, media.streams.a.sampleRate));
    out.push(f);
  }
  if (media.streams.b?.pcm) {
    const f = path.join(outDir, `${base}_被叫方向.wav`);
    await fs.promises.writeFile(f, encodeWav(media.streams.b.pcm, media.streams.b.sampleRate));
    out.push(f);
  }
  // 混合（对齐时间）
  const A = media.streams.a, B = media.streams.b;
  if (A?.pcm && B?.pcm) {
    const sr = A.sampleRate;
    const t0 = Math.min(A.firstUs ?? 0, B.firstUs ?? 0);
    const offA = Math.round(((A.firstUs ?? t0) - t0) / 1e6 * sr);
    const offB = Math.round(((B.firstUs ?? t0) - t0) / 1e6 * sr);
    const len = Math.max(offA + A.pcm.length, offB + B.pcm.length);
    const mix = new Int16Array(len);
    for (let i = 0; i < A.pcm.length; i++) {
      const j = offA + i; if (j < len) mix[j] = Math.max(-32768, Math.min(32767, mix[j] + (A.pcm[i] >> 1)));
    }
    for (let i = 0; i < B.pcm.length; i++) {
      const j = offB + i; if (j < len) mix[j] = Math.max(-32768, Math.min(32767, mix[j] + (B.pcm[i] >> 1)));
    }
    const f = path.join(outDir, `${base}_混合.wav`);
    await fs.promises.writeFile(f, encodeWav(mix, sr));
    out.push(f);
  }
  if (!out.length) throw new Error('无可导出音频（编码不支持或无 RTP）');
  return { files: out };
}

/** HTML 报告（自包含单文件） */
async function exportReport(analyzed, callId, outPath, opts, signal) {
  const ids = legIds(analyzed, callId);
  const msgs = analyzed.sipMsgs.filter(m => ids.has(m.callId)).sort((a, b) => a.tsUs - b.tsUs);
  const media = await analyzeMedia(analyzed, callId, null, signal);
  const mU = opts.maskUser, mIp = opts.maskIp;
  const ipM = (s) => maskIp(s, mIp);
  const rows = msgs.map(m => `<tr class="c-${msgClassSafe(m)}"><td>${fmtT(m.tsUs)}</td><td>${ipM(m.src)}</td><td>${ipM(m.dst)}</td><td>${esc(mU && m.kind === 'request' ? `${m.method} **** SIP/2.0` : m.startLine)}</td></tr>`).join('');
  const streams = Object.entries(media.streams).map(([slot, s]) =>
    `<div class="stream"><b>${slot === 'a' ? '主叫方向' : '被叫方向'}</b> ${esc(s.codec || '?')} ${s.pcm ? `${(s.pcm.length / s.sampleRate).toFixed(1)}s` : `未解码（${esc(s.unsupported || '')}）`} 丢包/间隔标记 ${s.marks?.length || 0} 处</div>`
  ).join('') || '<div class="stream">无媒体流</div>';
  const dtmfRows = media.dtmf.map(d => `<tr><td>${fmtT(d.startUs)}</td><td>${esc(d.digit)}</td><td>${esc(d.via)}</td><td>${d.durationMs?.toFixed ? d.durationMs.toFixed(0) + 'ms' : '-'}</td></tr>`).join('') || '<tr><td colspan=4>无</td></tr>';
  const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>M-Ryuga 通话报告 ${esc(callId)}</title>
<style>
:root{--bg:#0a0e14;--card:#111823;--fg:#dbe4ee;--mut:#6b7a8d;--cy:#22d3ee;--am:#f59e0b;--rd:#ef4444;--gr:#34d399}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:14px/1.6 'Segoe UI',system-ui;margin:0;padding:40px}
h1{font-size:22px;letter-spacing:.5px}.card{background:var(--card);border:1px solid #1f2937;border-radius:12px;padding:20px;margin:16px 0}
.kv{display:grid;grid-template-columns:140px 1fr;gap:6px 16px}.kv b{color:var(--mut);font-weight:500}
table{width:100%;border-collapse:collapse;font:12px/1.5 Consolas,monospace}th{color:var(--mut);text-align:left;font-weight:500;border-bottom:1px solid #243244;padding:6px}
td{border-bottom:1px solid #182230;padding:5px 6px}.c-ok{color:var(--gr)}.c-inv{color:var(--cy)}.c-bye{color:var(--am)}.c-c4xx{color:#fb923c}.c-c5xx{color:var(--rd)}.c-prov{color:#67e8f9}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;margin-right:6px}.b-err{background:#3b1113;color:#fca5a5}.b-warn{background:#3a2b10;color:#fcd34d}.b-info{background:#0e2a3b;color:#7dd3fc}
.stream{padding:6px 0;border-bottom:1px dashed #1f2937}
</style></head><body>
<h1>M-Ryuga 通话报告</h1>
<div class="card"><div class="kv">
<b>Call-ID</b><span>${esc(callId)}</span>
<b>主叫</b><span>${esc(maskUser(callId && (msgs[0]?.fromUser || ''), mU))}</span>
<b>被叫</b><span>${esc(maskUser(msgs[0]?.toUser || '', mU))}</span>
<b>开始</b><span>${msgs[0] ? fmtT(msgs[0].tsUs) : '-'}</span>
<b>结束</b><span>${msgs.length ? fmtT(msgs[msgs.length - 1].tsUs) : '-'}</span>
<b>报文数</b><span>${msgs.length}</span>
<b>编码</b><span>${esc([...new Set(analyzed.rtpStreams.filter(s => ids.has(s.callId)).map(s => s.codecName).filter(Boolean))].join(', ') || '-')}</span>
</div></div>
<div class="card"><h3>媒体</h3>${streams}</div>
<div class="card"><h3>DTMF 按键</h3><table><tr><th>时间</th><th>按键</th><th>方式</th><th>时长</th></tr>${dtmfRows}</table></div>
<div class="card"><h3>SIP 报文</h3><table><tr><th>时间</th><th>源</th><th>目的</th><th>首行</th></tr>${rows}</table></div>
<div style="color:var(--mut);font-size:12px">由 M-Ryuga 生成 · ${new Date().toLocaleString('zh-CN')}</div>
</body></html>`;
  await fs.promises.writeFile(outPath, html, 'utf8');
  return { path: outPath };
}

function msgClassSafe(m) {
  if (m.kind === 'request') return m.method === 'INVITE' ? 'inv' : (m.method === 'BYE' || m.method === 'CANCEL' ? 'bye' : 'ok');
  if (m.status >= 500) return 'c5xx';
  if (m.status >= 400) return 'c4xx';
  if (m.status >= 200) return 'ok';
  return 'prov';
}
function esc(s) { return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
function sanitizeName(s) { return String(s).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48); }

module.exports = { runExport, maskUser, maskIp };
