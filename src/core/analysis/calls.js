// M-Ryuga — 通话聚合引擎：将 SIP 消息 + RTP 流聚合成通话（dialog）模型
// 设计参考：Wireshark VoIP Calls / 文档旧版 Call-ID 聚合 + SDP 端点反查 + 方向判定兜底

const { ipKey } = require('../parse/textlog');
const { parseRtp, parseRtcp } = require('../rtp/parser');
const { RtpStream } = require('../media/assembler');
const { extractSipInfoDtmf } = require('../media/dtmf');

/**
 * CallAnalyzer：单文件分析上下文。
 * 一次 pass 收集 SIP 消息与 RTP 流，然后聚合为通话。
 */
class CallAnalyzer {
  constructor(fileId) {
    this.fileId = fileId;
    this.calls = new Map();          // callId -> call
    this.sipMsgs = [];               // 全部 SIP 消息（内存压缩存储：仅必要字段）
    this.currentSources = new Map(); // 定向四元组 + SSRC → 最近的归属分段
    this.rtpStreams = new Map();     // flowKey -> RtpStream
    this.sdpEndpoints = [];          // SDP 媒体端点 { callId, ip, port, dir, tsUs }
    this.stats = { totalPkts: 0, sipPkts: 0, rtpPkts: 0, rtcpPkts: 0, otherPkts: 0, bytes: 0, firstUs: null, lastUs: null };
    this._tcpReasm = new Map();      // TCP SIP 重组： "src>dst" -> { buf, startUs }
  }

  /** 处理一个解码后的包 */
  feed(tsUs, dec, meta) {
    const s = this.stats;
    s.totalPkts++;
    if (s.firstUs === null) s.firstUs = tsUs;
    s.lastUs = tsUs;

    const isUdp = dec.proto === 'UDP';
    const isTcp = dec.proto === 'TCP';

    // SIP 端口启发式 + 内容嗅探
    let sipPayloads = [];
    if (isUdp && dec.payload.length > 0) {
      if (looksSipUdp(dec.payload)) sipPayloads.push(dec.payload);
    } else if (isTcp && dec.payload.length > 0) {
      sipPayloads = this._tcpFeed(dec, tsUs);
    }

    let sawSip = false;
    for (const sipPayload of sipPayloads) {
      const { parseSip } = require('../sip/parser');
      const msg = parseSip(sipPayload, { srcIp: dec.srcIp, sport: dec.sport, dstIp: dec.dstIp, dport: dec.dport });
      if (msg && msg.isSip) {
        sawSip = true;
        this._onSip(tsUs, msg, meta);
      }
    }
    if (sawSip) { s.sipPkts++; return; }

    // RTP 判定：UDP + 长度 >= 12 + version=2，且 (端口范围或已知 SDP 端点)
    if (isUdp && dec.payload.length >= 12) {
      const rtp = parseRtp(dec.payload);
      if (rtp && this._isLikelyRtp(dec, rtp)) {
        s.rtpPkts++;
        this._onRtp(tsUs, dec, rtp, meta);
        return;
      }
    }
    if (isUdp && parseRtcp(dec.payload)) { s.rtcpPkts++; return; }
    s.otherPkts++;
  }

  _tcpFeed(dec, tsUs) {
    const key = `${dec.srcIp}:${dec.sport}>${dec.dstIp}:${dec.dport}`;
    let st = this._tcpReasm.get(key);
    if (!st || dec.tcpSyn) { st = { buf: Buffer.alloc(0), tsUs, seq: dec.tcpSeq }; this._tcpReasm.set(key, st); }
    st.buf = Buffer.concat([st.buf, dec.payload]);
    const frames = [];
    while (st.buf.length) {
      if (!st.frameEnd) {
        const idx = st.buf.indexOf('\r\n\r\n');
        if (idx < 0) {
          if (st.buf.length > 65536) this._tcpReasm.delete(key);
          break;
        }
        const header = st.buf.toString('latin1', 0, idx).replace(/\r\n[ \t]+/g, ' ');
        const length = /^(?:Content-Length|l)[ \t]*:([^\r\n]*)/im.exec(header);
        const value = length ? length[1].trim() : '0';
        if (!/^\d+$/.test(value) || Number(value) > 16 * 1024 * 1024) {
          this._tcpReasm.delete(key);
          break;
        }
        st.frameEnd = idx + 4 + Number(value);
      }
      if (st.buf.length < st.frameEnd) break;
      frames.push(st.buf.subarray(0, st.frameEnd));
      st.buf = st.buf.subarray(st.frameEnd);
      st.frameEnd = 0;
    }
    if (!st.buf.length) this._tcpReasm.delete(key);
    return frames;
  }

  _isLikelyRtp(dec, rtp) {
    // 已知 SDP 端点 → 高置信
    for (const ep of this.sdpEndpoints) {
      if ((dec.sport === ep.port || dec.dport === ep.port) && (ipKey(dec.srcIp) === ep.hostKey || ipKey(dec.dstIp) === ep.hostKey)) return true;
    }
    const p = dec.sport;
    // RFC5766 常用范围 + 16384-32768 常见软交换范围
    if ((p >= 16384 && p <= 32768) || (p >= 49152 && p <= 65535) || (p >= 1024 && p <= 5000)) {
      // PT 合理性：静态 pt 0/8/9/18/3 或动态 < 96 的 pt 较少；接受 0-127 但要求 marker/seq 合理
      return true;
    }
    return false;
  }

  _onSip(tsUs, msg, meta) {
    // 残缺报文（无 Call-ID / 无 From-To）无法归属通话，跳过而非让整次分析失败
    if (!msg || !msg.callId || !msg.from || !msg.to) return;
    // 消息瘦身存储
    const rec = {
      tsUs, off: meta.off, file: this.fileId, iface: meta.ifaceId,
      kind: msg.kind, method: msg.method, cseq: msg.cseq, cseqMethod: msg.cseqMethod,
      status: msg.status, reason: msg.reason,
      callId: msg.callId, fromUri: msg.from.uri, fromUser: msg.from.user, fromDisp: msg.from.disp, fromTag: msg.fromTag,
      toUri: msg.to.uri, toUser: msg.to.user, toDisp: msg.to.disp, toTag: msg.toTag,
      src: `${msg.srcIp}:${msg.sport}`, dst: `${msg.dstIp}:${msg.dport}`,
      via: msg.via, branch: msg.branch, contact: msg.contact, ua: msg.userAgent || msg.server,
      contentType: msg.contentType, replaces: msg.replaces, join: msg.join, referTo: msg.referTo,
      referredBy: msg.referredBy, rseq: msg.rseq, reasonPh: msg.reasonPh,
      subject: msg.subject, div: msg.div, pai: msg.pai, rpid: msg.rpid,
      startLine: msg.startLine,
      // 报文详情需要完整头域与正文（限长，避免大数据量占用过多内存）
      hdrs: (msg.hdrs || []).slice(0, 48).map(([k, v]) => [k, String(v).length > 512 ? String(v).slice(0, 512) + '…' : String(v)]),
      body: typeof msg.body === 'string' && msg.body.length ? msg.body.slice(0, 4096) : null
    };
    if (msg.method === 'INFO' && msg.body?.length > 4096) {
      [rec.infoDtmf] = extractSipInfoDtmf([{ tsUs, body: msg.body }]);
    }
    this.sipMsgs.push(rec);

    // 通话记录
    let call = this.calls.get(msg.callId);
    if (!call) {
      call = {
        callId: msg.callId,
        files: new Set([this.fileId]),
        msgs: [],
        rtpStreams: new Set(),
        sdp: [],
        fromUser: msg.from.user || msg.from.uri,
        toUser: msg.to.user || msg.to.uri,
        fromDisp: msg.from.disp,
        toDisp: msg.to.disp,
        firstUs: tsUs,
        lastUs: tsUs,
        srcIp: msg.srcIp, dstIp: msg.dstIp
      };
      this.calls.set(msg.callId, call);
    }
    call.msgs.push(rec);
    if (['BYE', 'CANCEL'].includes(msg.method) || ['BYE', 'CANCEL'].includes(msg.cseqMethod)) {
      call.mediaEndUs = Math.min(call.mediaEndUs ?? Infinity, tsUs);
    }
    call.lastUs = Math.max(call.lastUs, tsUs);
    if (!call.fromUser && msg.from.user) call.fromUser = msg.from.user;
    if (!call.toUser && msg.to.user) call.toUser = msg.to.user;

    // SDP 端点提取
    if (msg.contentType && msg.contentType.toLowerCase().includes('sdp') && msg.body) {
      const { parseSdp } = require('../sip/parser');
      const sdp = parseSdp(msg.body);
      if (sdp) {
        for (const m of sdp.media) {
          if (m.type === 'audio' && (m.connection || sdp.connection)) {
            const cIp = ((m.connection || sdp.connection).match(/^IN\s+IP[46]\s+(\S+)/i) || [])[1];
            const ep = { callId: msg.callId, ip: cIp || msg.srcIp, port: m.port, dir: m.direction || 'sendrecv', tsUs, fromTag: msg.fromTag, rtpmaps: m.rtpmaps, ptime: m.ptime, codecs: Object.values(m.rtpmaps).map(r => r.name).concat(m.formats.split(' ')) };
            ep.hostKey = ipKey(ep.ip);
            this.sdpEndpoints.push(ep);
            call.sdp.push(ep);
          }
        }
      }
    }
  }

  _onRtp(tsUs, dec, rtp, meta) {
    const flow = `${dec.srcIp}:${dec.sport}>${dec.dstIp}:${dec.dport}`;
    const key = `${flow}#${rtp.ssrc}`;
    const ep = this._matchEndpoint(dec, tsUs, flow, rtp.ssrc);
    let stream = this.currentSources.get(key);
    if (!stream || stream.callId !== (ep?.callId ?? null)) {
      stream = new RtpStream(flow, null);
      stream.ssrc = rtp.ssrc;
      stream.srcIp = dec.srcIp; stream.sport = dec.sport;
      stream.dstIp = dec.dstIp; stream.dport = dec.dport;
      stream.firstUs = tsUs;
      stream.lastUs = tsUs;
      stream.callId = ep?.callId ?? null;
      const segment = this.rtpStreams.size;
      this.rtpStreams.set(segment, stream);
      this.currentSources.set(key, stream);
      if (ep) this.calls.get(ep.callId).rtpStreams.add(segment);
    }
    stream.firstUs = Math.min(stream.firstUs, tsUs);
    stream.lastUs = Math.max(stream.lastUs, tsUs);
    stream.addRtp(tsUs, rtp, ep?.rtpmaps);
  }

  _matchEndpoint(dec, tsUs, flow, ssrc) {
    const matches = new Map();
    for (const ep of this.sdpEndpoints) {
      if (ep.tsUs > tsUs || tsUs >= (this.calls.get(ep.callId).mediaEndUs ?? Infinity)) continue;
      if ((ep.port === dec.dport && ep.hostKey === ipKey(dec.dstIp)) || (ep.port === dec.sport && ep.hostKey === ipKey(dec.srcIp))) {
        if (!matches.has(ep.callId) || ep.tsUs >= matches.get(ep.callId).tsUs) matches.set(ep.callId, ep);
      }
    }
    if (matches.size > 1) {
      // 新 offer 与新 SSRC 同时出现时，保留先前已独立绑定的不同 SSRC；同源竞争不猜测。
      const latest = Math.max(...Array.from(matches.values(), ep => ep.tsUs));
      for (const [id, ep] of matches) {
        if (ep.tsUs === latest) continue;
        const prior = Array.from(this.calls.get(id).rtpStreams, k => this.rtpStreams.get(k)).filter(s => s.key === flow);
        if (prior.length && prior.every(s => s.ssrc !== ssrc && s.lastUs < latest)) matches.delete(id);
      }
    }
    return matches.size === 1 ? matches.values().next().value : null;
  }

  /** 聚合收尾：把 RTP 流按 callId 归属并双向配对 */
  finalize() {
    // SBC leg 配对：同一通通话在 SBC 两侧产生两个 dialog（Call-ID 不同），
    // 通常表现为：被叫号码相同、主叫号码差一个 'a' 前缀（SBC 加的 A-leg 标记）、
    // 时间戳相差 < 3s。把它们合并成一通。
    for (const ep of this.sdpEndpoints) ep.endUs = this.calls.get(ep.callId).mediaEndUs;
    this._mergeSbcLegs();
    // 为每路流确定方向（基于通话内 SDP 的 fromTag）
    for (const call of this.calls.values()) {
      const ep0 = call.sdp[0]; // 第一个 offer（通常主叫→被叫）
      for (const key of call.rtpStreams) {
        const st = this.rtpStreams.get(key);
        if (!st) continue;
        if (ep0) {
          // offer 来自 from 侧：其 SDP 描述对方(本端)收流端口 → A2B = B→A 网络方向
          st.dir = this._guessDir(call, st, ep0);
        } else {
          st.dir = null;
        }
      }
      call.rtpStreams = [...call.rtpStreams].map(k => this.rtpStreams.get(k).finalize()).filter(Boolean);
    }
    return [...this.calls.values()];
  }

  /**
   * SBC leg 配对合并。
   * 规则（满足全部才合并）：
   *   1) 两个 call 的 fromUser 互为 "a" + 对方 或 对方 + "a" 前缀（SBC 改写主叫号码）
   *   2) toUser 完全相同（被叫号码）
   *   3) 两个 call 的 firstUs 相差 < 3s（SBC 转发延迟）
   *   4) 尚未被合并过
   * 合并时保留主侧（先发生的 leg）的 callId，把另一侧的 msgs/rtpStreams/sdp 并入。
   */
  _mergeSbcLegs() {
    const calls = [...this.calls.values()];
    const merged = new Set();
    const norm = u => (u || '').replace(/^a/, '').replace(/[^\d]/g, '');
    for (let i = 0; i < calls.length; i++) {
      const a = calls[i];
      if (merged.has(a.callId)) continue;
      const aFrom = norm(a.fromUser);
      const aTo = norm(a.toUser);
      if (!aFrom || !aTo) continue;
      for (let j = i + 1; j < calls.length; j++) {
        const b = calls[j];
        if (merged.has(b.callId)) continue;
        const bFrom = norm(b.fromUser);
        const bTo = norm(b.toUser);
        if (!bFrom || !bTo) continue;
        // 规则 1：主叫号码去 'a' 前缀后相同
        if (aFrom !== bFrom || !((a.fromUser === 'a' + b.fromUser) || (b.fromUser === 'a' + a.fromUser))) continue;
        // 规则 2：被叫号码相同
        if (aTo !== bTo) continue;
        // 规则 3：时间差 < 3s
        const dt = Math.abs(a.firstUs - b.firstUs);
        if (dt > 3e6) continue;
        // 合并：先发生的为主侧
        const master = a.firstUs <= b.firstUs ? a : b;
        const slave = a.firstUs <= b.firstUs ? b : a;
        // 并入消息
        master.msgs.push(...slave.msgs);
        // 并入 RTP 流
        for (const k of slave.rtpStreams) master.rtpStreams.add(k);
        // 并入 SDP
        master.sdp.push(...slave.sdp);
        // 更新 RTP 流的 callId 指向主侧
        for (const k of slave.rtpStreams) {
          const st = this.rtpStreams.get(k);
          if (st) st.callId = master.callId;
        }
        // 更新时间范围
        master.firstUs = Math.min(master.firstUs, slave.firstUs);
        master.lastUs = Math.max(master.lastUs, slave.lastUs);
        // 标记已合并
        merged.add(slave.callId);
        // 记录 leg 关系（供 ladder 显示）
        master.mergedLegs = master.mergedLegs || [master.callId];
        master.mergedLegs.push(slave.callId);
        break; // 每个 master 只合并一个 slave
      }
    }
    // 从 calls map 删除被合并的
    for (const id of merged) this.calls.delete(id);
  }

  _guessDir(call, stream, ep0) {
    // ep0 是主叫侧 offer：SDP 声明的是主叫的接收地址
    // 发往 (ep0.ip, ep0.port) = 被叫→主叫（B2A）；其余（源自主叫端点）= 主叫→被叫（A2B）
    if (ipKey(stream.dstIp) === ep0.hostKey && stream.dport === ep0.port) return 'B2A';
    return 'A2B';
  }
}

function looksSipUdp(payload) {
  if (payload.length < 16 || payload[0] < 65 || payload[0] > 90) return false;
  // parseSip 接受最长 4096 字节的起始行，另留 CRLF 两字节。
  const head = payload.slice(0, 4098).toString('latin1');
  if (/^SIP\/2\.0 \d{3}/.test(head)) return true;
  const m = head.match(/^([A-Z]+) \S+ SIP\/2\.0\r?\n/);
  if (m) {
    const KNOWN = ['INVITE', 'ACK', 'BYE', 'CANCEL', 'REGISTER', 'OPTIONS', 'INFO', 'PRACK', 'UPDATE', 'REFER', 'SUBSCRIBE', 'NOTIFY', 'MESSAGE', 'PUBLISH'];
    return KNOWN.includes(m[1]);
  }
  return false;
}

module.exports = { CallAnalyzer, looksSipUdp };
