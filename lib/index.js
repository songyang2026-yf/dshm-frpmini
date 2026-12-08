/**
 * dshm-frpmini — 纯 JS 的 frp 客户端（http proxy），用于在鸿蒙端侧提供公网隧道。
 *
 * 背景：DSH 控制台插件的 frpc 自动下载不支持 openharmony-arm64，鸿蒙沙箱又禁止执行
 * 未签名的第三方二进制；本插件在宿主 Node 进程内直接实现 frp 协议（TLS + yamux +
 * AES-CFB 控制流加密），把 frps 的流量转发到本机 DSH 控制台的 LAN 服务。
 *
 * 配置来源：~/.dsh/dsh-console-tunnel.auto.json（由 DSH 控制台插件从云端刷新）。
 * 无配置或未启用时静默待机，不影响宿主启动。
 *
 * 安全：frps 证书按 TOFU 固定指纹（~/.dsh/dshm-frpmini-pin.json）；缓冲区、工作连接、
 * 空闲时间均有上限；自检走标准 CA 校验。
 */

import os from 'node:os'
import fs from 'node:fs'
import path from 'node:path'
import tls from 'node:tls'
import net from 'node:net'
import https from 'node:https'
import crypto from 'node:crypto'

export const name = 'dshm-frpmini'
export const inject = []

const HOME = os.homedir()
const CFG_PATH = path.join(HOME, '.dsh', 'dsh-console-tunnel.auto.json')
const LOG_PATH = path.join(HOME, '.dsh', 'dshm-frpmini.log')
const PIN_PATH = path.join(HOME, '.dsh', 'dshm-frpmini-pin.json')
const LOCAL_HOST = '127.0.0.1'
const LOCAL_PORT = 8899
const RECONNECT_MS = 3000
const HEARTBEAT_MS = 25000

const MAX_DATA_FRAME = 1024 * 1024      // yamux DATA 帧上限
const MAX_MSG = 64 * 1024               // frp 消息体上限（协议自身 10KB）
const MAX_OUTQ = 8 * 1024 * 1024        // 待发队列上限
const MAX_WORK = 32                     // 并发工作连接上限
const WORK_IDLE_MS = 5 * 60 * 1000      // 工作连接空闲超时
const CONTROL_IDLE_MS = 90 * 1000       // 控制连接空闲超时

const T = {
  LOGIN: 'o', LOGIN_RESP: '1', NEW_PROXY: 'p', NEW_PROXY_RESP: '2',
  NEW_WORK_CONN: 'w', REQ_WORK_CONN: 'r', START_WORK_CONN: 's', PING: 'h', PONG: '4'
}
const Y = { DATA: 0, WU: 1, PING: 2, GOAWAY: 3 }
const F = { SYN: 1, ACK: 2, FIN: 4, RST: 8 }
const INIT_WINDOW = 256 * 1024
const EMPTY = Buffer.alloc(0)

let running = false
let retryTimer = null
let heartbeat = null
let routeCheck = null
let current = null
let workCount = 0
let pinBlocked = false

function log(...a) {
  const line = new Date().toISOString().slice(11, 23) + ' ' + a.map(String).join(' ')
  try { console.log('[dshm-frpmini]', line) } catch (_) { }
  try {
    if (!fs.existsSync(LOG_PATH)) fs.writeFileSync(LOG_PATH, '', { mode: 0o600 })
    try { fs.chmodSync(LOG_PATH, 0o600) } catch (_) { }
    const st = fs.statSync(LOG_PATH)
    if (st.size > 512 * 1024) fs.writeFileSync(LOG_PATH, '', { mode: 0o600 })
    fs.appendFileSync(LOG_PATH, line + '\n', { mode: 0o600 })
  } catch (_) { }
}

function md5hex(s) { return crypto.createHash('md5').update(s).digest('hex') }
function authKey(token, ts) { return md5hex(String(token) + String(ts)) }
function sha256hex(buf) { return crypto.createHash('sha256').update(buf).digest('hex') }

function packMsg(type, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  const head = Buffer.alloc(9)
  head[0] = type.charCodeAt(0)
  head.writeUInt32BE(0, 1)
  head.writeUInt32BE(body.length, 5)
  return Buffer.concat([head, body])
}

function readConfig() {
  let raw
  try { raw = fs.readFileSync(CFG_PATH, 'utf8') } catch (_) { return null }
  let cfg
  try { cfg = JSON.parse(raw) } catch (_) { return null }
  if (!cfg || typeof cfg !== 'object') return null
  if (typeof cfg.serverAddr !== 'string' || !/^[A-Za-z0-9.-]{1,253}$/.test(cfg.serverAddr)) return null
  const port = Number(cfg.serverPort)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  if (typeof cfg.authToken !== 'string' || cfg.authToken.length < 8) return null
  if (!Array.isArray(cfg.customDomains) || !cfg.customDomains.length) return null
  if (!Array.isArray(cfg.locations) || !cfg.locations.length) return null
  if (!cfg.customDomains.every((d) => typeof d === 'string' && d.length < 256)) return null
  if (!cfg.locations.every((l) => typeof l === 'string' && l.length < 512)) return null
  if (cfg.publicUrl) {
    if (!/^https:\/\//i.test(String(cfg.publicUrl))) return null
    let u
    try { u = new URL(String(cfg.publicUrl)) } catch (_) { return null }
    if (!cfg.customDomains.includes(u.hostname)) return null
  }
  return cfg
}

// ---------------- 证书固定（TOFU） ----------------
function readPin() {
  try {
    const j = JSON.parse(fs.readFileSync(PIN_PATH, 'utf8'))
    if (j && typeof j.sha256 === 'string' && /^[0-9a-f]{64}$/.test(j.sha256)) return j
  } catch (_) { }
  return null
}

function savePin(fp, cfg) {
  try {
    fs.writeFileSync(PIN_PATH, JSON.stringify({
      host: cfg.serverAddr, port: Number(cfg.serverPort), sha256: fp, at: Date.now()
    }, null, 1), { mode: 0o600 })
    fs.chmodSync(PIN_PATH, 0o600)
  } catch (_) { }
}

function checkPin(sock, cfg) {
  let cert
  try { cert = sock.getPeerCertificate() } catch (_) { cert = null }
  if (!cert || !cert.raw) throw Object.assign(new Error('frps 未提供证书'), { fatal: true })
  const fp = sha256hex(cert.raw)
  const pin = readPin()
  if (pin) {
    if (pin.sha256 !== fp) {
      pinBlocked = true
      throw Object.assign(new Error(
        'frps 证书指纹不匹配，已停止隧道（疑似中间人）。如确认服务端换证，删除 ' + PIN_PATH + ' 后重启应用'
      ), { fatal: true })
    }
    return fp
  }
  savePin(fp, cfg)
  log('首次固定 frps 证书指纹: ' + fp.slice(0, 16) + '…')
  return fp
}

// ---------------- yamux ----------------
class Flow {
  constructor(session, id) {
    this.session = session; this.id = id
    this.sendWindow = INIT_WINDOW; this.outq = []
    this.outqBytes = 0
    this.dataCb = null; this.finCb = null; this.closed = false
  }
  onData(cb) { this.dataCb = cb }
  onFin(cb) { this.finCb = cb }
  push(d, fin) {
    if (d && d.length && this.dataCb) this.dataCb(d)
    if (fin && this.finCb) this.finCb()
  }
  write(d) {
    if (this.closed || !d || !d.length) return
    if (this.outqBytes + d.length > MAX_OUTQ) { this.reset(); return }
    this.outq.push(Buffer.from(d)); this.outqBytes += d.length; this.flush()
  }
  flush() {
    while (this.outq.length && this.sendWindow > 0) {
      const d = this.outq[0]
      const n = Math.min(d.length, this.sendWindow)
      const part = n === d.length ? d : d.subarray(0, n)
      this.session.frame(Y.DATA, 0, this.id, part.length, part)
      this.sendWindow -= n
      this.outqBytes -= n
      if (n === d.length) this.outq.shift(); else this.outq[0] = d.subarray(n)
    }
  }
  addWindow(delta) { this.sendWindow += delta; this.flush() }
  end() { if (!this.closed) { this.session.frame(Y.WU, F.FIN, this.id, 0, EMPTY); this.closed = true; this.session.closeStream(this.id) } }
  reset() { if (!this.closed) { this.session.frame(Y.WU, F.RST, this.id, 0, EMPTY); this.closed = true; this.session.closeStream(this.id) } }
}

class YamuxClient {
  constructor(sock) {
    this.sock = sock; this.streams = new Map(); this.nextId = 1; this.buf = Buffer.alloc(0)
    sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump() })
    sock.on('close', () => { for (const s of this.streams.values()) { s.closed = true; s.push(EMPTY, true) } this.streams.clear() })
    sock.on('error', () => { })
  }
  open() {
    const id = this.nextId; this.nextId += 2
    const st = new Flow(this, id); this.streams.set(id, st)
    this.frame(Y.WU, F.SYN, id, 0, EMPTY)
    return st
  }
  closeStream(id) { this.streams.delete(id) }
  frame(type, flags, id, len, payload) {
    const h = Buffer.alloc(12)
    h[0] = 0; h[1] = type; h.writeUInt16BE(flags, 2); h.writeUInt32BE(id, 4); h.writeUInt32BE(len, 8)
    try { this.sock.write(Buffer.concat([h, payload || EMPTY])) } catch (_) { }
  }
  pump() {
    while (this.buf.length >= 12) {
      const type = this.buf[1], flags = this.buf.readUInt16BE(2)
      const id = this.buf.readUInt32BE(4), len = this.buf.readUInt32BE(8)
      if (type === Y.DATA && len > MAX_DATA_FRAME) { this.sock.destroy(); return }
      const plen = type === Y.DATA ? len : 0
      if (this.buf.length < 12 + plen) break
      const payload = this.buf.subarray(12, 12 + plen)
      this.buf = this.buf.subarray(12 + plen)
      this.handle(type, flags, id, len, payload)
    }
  }
  handle(type, flags, id, len, payload) {
    if (type === Y.PING) { this.frame(Y.PING, F.ACK, 0, len, EMPTY); return }
    if (type === Y.GOAWAY) { try { this.sock.destroy() } catch (_) { } return }
    if (type === Y.DATA) {
      const st = this.streams.get(id); if (!st) return
      st.push(payload, (flags & F.FIN) !== 0)
      this.frame(Y.WU, 0, id, len, EMPTY)
      if (flags & F.FIN) { st.closed = true; this.closeStream(id) }
      return
    }
    if (type === Y.WU) {
      const st = this.streams.get(id); if (!st) return
      if (flags & (F.RST | F.FIN)) { st.closed = true; st.push(EMPTY, true); this.closeStream(id); return }
      st.addWindow(len)
    }
  }
}

// ---------------- 控制流：明文登录后切 AES-CFB ----------------
class ControlChannel {
  constructor(flow) {
    this.flow = flow
    this.raw = Buffer.alloc(0); this.plain = Buffer.alloc(0)
    this.dec = null; this.enc = null; this.waiters = []
    this.mode = 'plain'
    flow.onData((d) => this.onRaw(d))
    flow.onFin(() => this._pump())
  }
  onRaw(d) {
    if (this.raw.length + d.length > MAX_MSG * 2) { try { this.flow.session.sock.destroy() } catch (_) { } return }
    this.raw = Buffer.concat([this.raw, d])
    if (this.mode === 'plain') { this._tryPlain(); return }
    if (!this.dec) {
      if (this.raw.length < 16) return
      const iv = this.raw.subarray(0, 16); this.raw = this.raw.subarray(16)
      this.dec = crypto.createDecipheriv('aes-128-cfb', this.key, iv)
    }
    if (this.raw.length) { this.plain = Buffer.concat([this.plain, this.dec.update(this.raw)]); this.raw = EMPTY }
    this._pump()
  }
  _tryPlain() {
    if (this.raw.length < 9) return
    const len = this.raw.readUInt32BE(5)
    if (len > MAX_MSG) { try { this.flow.session.sock.destroy() } catch (_) { } return }
    if (this.raw.length < 9 + len) return
    const msg = this.raw.subarray(0, 9 + len)
    this.raw = this.raw.subarray(9 + len)
    this.plain = Buffer.concat([this.plain, msg])
    this.mode = 'crypto'
    if (this.raw.length) this.onRaw(EMPTY)
    this._pump()
  }
  _pump() {
    while (this.waiters.length) {
      const w = this.waiters[0]
      if (this.plain.length >= w.need) {
        this.waiters.shift()
        const out = this.plain.subarray(0, w.need)
        this.plain = this.plain.subarray(w.need)
        w.resolve(out)
      } else break
    }
  }
  readExactly(n) {
    if (this.plain.length >= n) { const out = this.plain.subarray(0, n); this.plain = this.plain.subarray(n); return Promise.resolve(out) }
    return new Promise((r) => { this.waiters.push({ need: n, resolve: r }); this._pump() })
  }
  async readMsg() {
    const head = await this.readExactly(9)
    const type = String.fromCharCode(head[0])
    const len = head.readUInt32BE(5)
    if (len > MAX_MSG) throw Object.assign(new Error('消息体超长: ' + len), { fatal: false })
    const body = len ? await this.readExactly(len) : EMPTY
    return { type, obj: len ? JSON.parse(body.toString('utf8')) : {} }
  }
  writePlain(type, obj) { this.flow.write(packMsg(type, obj)) }
  writeEnc(type, obj) {
    if (!this.enc) {
      const iv = crypto.randomBytes(16)
      this.enc = crypto.createCipheriv('aes-128-cfb', this.key, iv)
      this.flow.write(iv)
    }
    this.flow.write(this.enc.update(packMsg(type, obj)))
  }
}

class PlainChannel {
  constructor(flow) {
    this.flow = flow; this.buf = Buffer.alloc(0); this.waiters = []
    flow.onData((d) => {
      this.buf = Buffer.concat([this.buf, d])
      if (this.buf.length > MAX_MSG * 4) { try { this.flow.reset() } catch (_) { } return }
      this._pump()
    })
  }
  _pump() {
    while (this.waiters.length) {
      const w = this.waiters[0]
      if (this.buf.length >= w.need) {
        this.waiters.shift()
        const out = this.buf.subarray(0, w.need); this.buf = this.buf.subarray(w.need); w.resolve(out)
      } else break
    }
  }
  readExactly(n) {
    if (this.buf.length >= n) { const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return Promise.resolve(out) }
    return new Promise((r) => { this.waiters.push({ need: n, resolve: r }); this._pump() })
  }
  async readMsg() {
    const head = await this.readExactly(9)
    const type = String.fromCharCode(head[0])
    const len = head.readUInt32BE(5)
    if (len > MAX_MSG) throw Object.assign(new Error('消息体超长: ' + len), { fatal: false })
    const body = len ? await this.readExactly(len) : EMPTY
    return { type, obj: len ? JSON.parse(body.toString('utf8')) : {} }
  }
  writeMsg(type, obj) { this.flow.write(packMsg(type, obj)) }
}

// ---------------- 连接生命周期 ----------------
function withTimeout(promise, ms, onTimeout) {
  return new Promise((resolve, reject) => {
    let done = false
    const timer = setTimeout(() => {
      if (done) return
      done = true
      try { onTimeout() } catch (_) { }
      reject(new Error('空闲超时'))
    }, ms)
    promise.then(
      (v) => { if (done) return; done = true; clearTimeout(timer); resolve(v) },
      (e) => { if (done) return; done = true; clearTimeout(timer); reject(e) }
    )
  })
}

function connectTLS(cfg) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: cfg.serverAddr, port: Number(cfg.serverPort), rejectUnauthorized: false }, () => {
      try {
        checkPin(sock, cfg)
        resolve(sock)
      } catch (e) {
        try { sock.destroy() } catch (_) { }
        reject(e)
      }
    })
    sock.on('error', reject)
    setTimeout(() => reject(new Error('tls timeout')), 15000)
  })
}

async function connectOnce() {
  const cfg = readConfig()
  if (!cfg) { log('无隧道配置，待机'); return }
  const key = crypto.pbkdf2Sync(Buffer.from(String(cfg.authToken)), 'frp', 64, 16, 'sha1')
  const sock = await connectTLS(cfg)
  current = sock
  sock.on('close', () => { if (running) scheduleReconnect() })
  sock.on('error', () => { })

  const mux = new YamuxClient(sock)
  const ctlFlow = mux.open()
  const ctl = new ControlChannel(ctlFlow)
  ctl.key = key

  const ts = Math.floor(Date.now() / 1000)
  const runId = crypto.randomBytes(8).toString('hex')
  ctl.writePlain(T.LOGIN, {
    version: '0.62.1', hostname: 'dshm-frpmini', os: 'linux', arch: 'arm64',
    user: '', privilege_key: authKey(cfg.authToken, ts), timestamp: ts, run_id: runId, pool_count: 1
  })
  const r1 = await withTimeout(ctl.readMsg(), CONTROL_IDLE_MS, () => { try { sock.destroy() } catch (_) { } })
  if (r1.type !== T.LOGIN_RESP || r1.obj.error) throw new Error('登录失败: ' + JSON.stringify(r1.obj))
  const serverRunId = r1.obj.run_id || runId
  log('已登录 frps，run_id=' + serverRunId)

  ctl.writeEnc(T.NEW_PROXY, {
    proxy_name: cfg.name, proxy_type: 'http',
    custom_domains: cfg.customDomains, locations: cfg.locations,
    use_encryption: false, use_compression: false
  })

  if (heartbeat) clearInterval(heartbeat)
  heartbeat = setInterval(() => {
    try {
      const t = Math.floor(Date.now() / 1000)
      ctl.writeEnc(T.PING, { privilege_key: authKey(cfg.authToken, t), timestamp: t })
    } catch (_) { }
  }, HEARTBEAT_MS)

  while (running) {
    const m = await withTimeout(ctl.readMsg(), CONTROL_IDLE_MS, () => { try { sock.destroy() } catch (_) { } })
    if (!running) return
    if (m.type === T.REQ_WORK_CONN) { openWorkConn(mux, serverRunId, cfg); continue }
    if (m.type === T.NEW_PROXY_RESP) {
      if (m.obj && m.obj.error) throw new Error('代理注册失败: ' + m.obj.error)
      log('隧道已注册: ' + (cfg.publicUrl || m.obj.remote_addr))
      const check = () => verifyRoute(cfg).then((ok) => {
        if (!ok && running && current === sock) {
          log('公网路由 404，重连刷新')
          try { sock.destroy() } catch (_) { }
        }
      }).catch(() => { })
      check()
      if (routeCheck) clearInterval(routeCheck)
      routeCheck = setInterval(check, 60000)
      continue
    }
    if (m.type === T.PING) { ctl.writeEnc(T.PONG, {}); continue }
  }
}

function openWorkConn(mux, runId, cfg) {
  if (workCount >= MAX_WORK) { log('工作连接已达上限 ' + MAX_WORK + '，忽略本次请求'); return }
  workCount += 1
  const wf = mux.open()
  const ch = new PlainChannel(wf)
  let done = false
  let idle = setTimeout(finish, WORK_IDLE_MS)
  function finish() {
    if (done) return
    done = true
    workCount -= 1
    clearTimeout(idle)
    try { wf.reset() } catch (_) { }
  }
  function touch() { clearTimeout(idle); idle = setTimeout(finish, WORK_IDLE_MS) }

  const ts = Math.floor(Date.now() / 1000)
  ch.writeMsg(T.NEW_WORK_CONN, { run_id: runId, privilege_key: authKey(cfg.authToken, ts), timestamp: ts })
  ch.readMsg().then((m) => {
    if (m.type !== T.START_WORK_CONN || (m.obj && m.obj.error)) { finish(); return }
    const local = net.connect(LOCAL_PORT, LOCAL_HOST)
    local.on('data', (d) => { touch(); wf.write(d) })
    local.on('end', () => wf.end())
    local.on('error', () => finish())
    local.on('close', () => { if (wf.closed) finish() })
    wf.onData((d) => { touch(); if (d && d.length) local.write(d) })
    wf.onFin(() => local.end())
    if (ch.buf.length) { local.write(ch.buf); ch.buf = EMPTY }
    touch()
  }).catch(() => finish())
}

function verifyRoute(cfg) {
  return new Promise((resolve) => {
    if (!cfg.publicUrl) return resolve(true)
    let url
    try { url = new URL(String(cfg.publicUrl).replace(/\/+$/, '') + '/info') } catch (_) { return resolve(true) }
    const req = https.get({
      host: url.hostname, port: url.port || 443, path: url.pathname,
      servername: url.hostname, timeout: 8000,
      headers: { 'user-agent': 'dshm-frpmini' }
    }, (res) => {
      let body = ''
      res.on('data', (d) => { body += d })
      res.on('end', () => {
        const isFrp404 = res.statusCode === 404 && body.indexOf('frp') >= 0
        resolve(!isFrp404)
      })
    })
    req.on('timeout', () => { req.destroy(); resolve(true) })
    req.on('error', () => resolve(true))
  })
}

function scheduleReconnect() {
  if (!running || pinBlocked) return
  if (retryTimer) return
  retryTimer = setTimeout(() => { retryTimer = null; start() }, RECONNECT_MS)
}

function start() {
  if (!running || pinBlocked) return
  if (heartbeat) { clearInterval(heartbeat); heartbeat = null }
  if (routeCheck) { clearInterval(routeCheck); routeCheck = null }
  connectOnce().catch((e) => {
    const msg = e && e.message ? e.message : String(e)
    log('连接失败: ' + msg)
    try { if (current) current.destroy() } catch (_) { }
    if (!running) return
    if (e && e.fatal) { pinBlocked = true; log('已停止隧道：' + msg); return }
    if (msg.indexOf('already exists') >= 0) {
      retryTimer = setTimeout(() => { retryTimer = null; start() }, 30000)
      return
    }
    scheduleReconnect()
  })
}

export function apply(ctx) {
  if (running) return
  running = true
  log('启动（配置: ' + CFG_PATH + '）')
  start()
  if (ctx && typeof ctx.on === 'function') {
    ctx.on('dispose', () => {
      running = false
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null }
      if (heartbeat) { clearInterval(heartbeat); heartbeat = null }
      if (routeCheck) { clearInterval(routeCheck); routeCheck = null }
      try { if (current) current.destroy() } catch (_) { }
      current = null
      log('已停止')
    })
  }
}
