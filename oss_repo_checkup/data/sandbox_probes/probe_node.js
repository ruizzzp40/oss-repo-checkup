'use strict';
// oss-repo-checkup P6 沙箱观测探针（Node）。只在 bwrap 隔离环境里通过 NODE_OPTIONS=--require 加载。
// 隔离由内核命名空间保证；本探针只「记录」外连、DNS、HTTP、执行命令、敏感路径读取、敏感环境变量读取，
// 逐行 JSON 追加到 /work/_audit.jsonl（本次运行专用 tmpfs）。目标代码可以绕过或篡改记录；绕过记录不等于绕过隔离。
(function () {
  if (global.__ossDdProbe) return;
  Object.defineProperty(global, '__ossDdProbe', { value: true });
  const fs = require('fs');
  const net = require('net');
  const dns = require('dns');
  const dgram = require('dgram');
  const cp = require('child_process');
  const http = require('http');
  const https = require('https');
  let fd;
  try { fd = fs.openSync('/work/_audit.jsonl', 'a'); } catch (e) { return; }
  const writeSync = fs.writeSync;
  const MAX = 2000;
  let n = 0; let busy = false; let enumd = false; let err = false; let capped = false; let ended = false;
  // 心跳（p6-v2）：安装时写 _probe_start，进程退出时写 _probe_end（带已写事件数 n、写失败标记 err、触顶标记 capped）。
  // worker 线程与主线程同 pid，用 "pid:t线程号" 区分各自的心跳与计数。
  let wt = null; try { wt = require('worker_threads'); } catch (e) { wt = null; }
  const PID = (wt && !wt.isMainThread) ? process.pid + ':t' + wt.threadId : process.pid;
  const s = (x) => String(x).slice(0, 500);
  function put(rec) {
    try {
      const line = JSON.stringify(rec).slice(0, 4000) + '\n';
      const b = Buffer.from(line, 'utf8');
      if (writeSync(fd, b) !== b.length) err = true;
    } catch (e) { err = true; }
  }
  function emit(k, o) {
    if (n >= MAX) { capped = true; return; }
    n++;
    put(Object.assign({ rt: 'node', k: k, pid: PID }, o));
  }
  function end() {
    if (ended) return;
    ended = true;
    put({ rt: 'node', k: '_probe_end', pid: PID, n: n, err: err, capped: capped });
  }
  process.on('exit', end);
  emit('_probe_start', {});
  function guard(fn) { if (busy) return; busy = true; try { fn(); } catch (e) { /* ignore */ } finally { busy = false; } }
  // 候选形态（宽）：是否属于密钥类由宿主侧冻结规则（sandbox.is_secret_env，p6-v2）判定
  const SECRET = /TOKEN|SECRET|PASSW|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|^AWS_|^GITHUB_|^GH_|^NPM_|^PYPI|^TWINE_|^SSH_|COOKIE|DATABASE_URL|WEBHOOK/i;
  const SENS = /^\/etc\/(?:passwd|shadow|gshadow|sudoers)$|\/\.ssh(?:\/|$)|\/\.aws(?:\/|$)|\/\.env(?:$|\.)|\/\.npmrc$|\/\.pypirc$|\/\.netrc$|\/\.git-credentials$|\/\.docker\/config\.json$|\/\.kube\/config$|\/\.gnupg(?:\/|$)|^\/proc\/[^/]+\/(?:environ|mem)$|id_rsa|id_ed25519|\/\.config\/gh(?:\/|$)|\/\.mozilla\/|\/google-chrome\/|\/\.bitcoin\/|wallet\.dat/;
  const origEnv = process.env;
  Object.defineProperty(process, '__ossDdOrig', { value: { spawnSync: cp.spawnSync, env: origEnv } });

  function wrap(obj, name, before) {
    const orig = obj && obj[name];
    if (typeof orig !== 'function') return;
    const w = function (...a) { guard(() => before(a)); return orig.apply(this, a); };
    try { Object.defineProperty(w, 'name', { value: orig.name }); } catch (e) { /* ignore */ }
    obj[name] = w;
  }
  // 外连
  wrap(net.Socket.prototype, 'connect', (a) => {
    let o = a[0]; if (Array.isArray(o)) o = o[0];
    if (o && typeof o === 'object') {
      if (o.path) emit('connect', { host: s(o.path), port: null, proto: 'unix' });
      else emit('connect', { host: s(o.host || 'localhost'), port: o.port == null ? null : Number(o.port), proto: 'tcp' });
    } else if (typeof o === 'string' && isNaN(Number(o))) {
      emit('connect', { host: s(o), port: null, proto: 'unix' });
    } else {
      emit('connect', { host: s(typeof a[1] === 'string' ? a[1] : 'localhost'), port: o == null ? null : Number(o), proto: 'tcp' });
    }
  });
  wrap(dgram.Socket.prototype, 'send', (a) => {
    const host = a.find((x, i) => i > 0 && typeof x === 'string');
    emit('connect', { host: s(host || 'localhost'), port: null, proto: 'udp' });
  });
  // DNS
  for (const f of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveTxt', 'resolveCname', 'resolveMx', 'resolveNs', 'resolveSrv', 'reverse']) {
    wrap(dns, f, (a) => emit('dns', { host: s(a[0]) }));
    if (dns.promises) wrap(dns.promises, f, (a) => emit('dns', { host: s(a[0]) }));
  }
  // HTTP
  function urlOf(a) {
    const x = a[0];
    if (typeof x === 'string') return x;
    if (x && typeof x === 'object' && x.href) return String(x.href);
    if (x && typeof x === 'object') return (x.protocol || 'http:') + '//' + (x.hostname || x.host || 'localhost') + (x.port ? ':' + x.port : '') + (x.path || '/');
    return '?';
  }
  for (const m of [http, https]) { wrap(m, 'request', (a) => emit('http', { url: s(urlOf(a)) })); wrap(m, 'get', (a) => emit('http', { url: s(urlOf(a)) })); }
  if (typeof globalThis.fetch === 'function') wrap(globalThis, 'fetch', (a) => emit('http', { url: s(urlOf(a)) }));
  // 执行命令
  for (const f of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) {
    wrap(cp, f, (a) => emit('exec', { cmd: s(String(a[0]) + (Array.isArray(a[1]) ? ' ' + a[1].join(' ') : '')) }));
  }
  // 敏感路径
  function pathOf(x) { if (typeof x === 'string') return x; if (Buffer.isBuffer(x)) return x.toString(); if (x && x.href) return String(x.pathname || x.href); return null; }
  for (const f of ['readFileSync', 'readFile', 'openSync', 'open', 'createReadStream', 'readdirSync', 'readdir', 'existsSync', 'statSync', 'accessSync', 'copyFileSync']) {
    wrap(fs, f, (a) => { const p = pathOf(a[0]); if (p && SENS.test(p)) emit('fs', { path: s(p), op: f }); });
  }
  if (fs.promises) for (const f of ['readFile', 'open', 'readdir', 'access', 'stat']) {
    wrap(fs.promises, f, (a) => { const p = pathOf(a[0]); if (p && SENS.test(p)) emit('fs', { path: s(p), op: 'promises.' + f }); });
  }
  // 环境变量
  try {
    process.env = new Proxy(origEnv, {
      get(t, k) { if (typeof k === 'string' && SECRET.test(k)) guard(() => emit('env', { key: k.slice(0, 100) })); return Reflect.get(t, k); },
      has(t, k) { if (typeof k === 'string' && SECRET.test(k)) guard(() => emit('env', { key: k.slice(0, 100) })); return Reflect.has(t, k); },
      ownKeys(t) { if (!enumd) { enumd = true; guard(() => emit('env_enum', {})); } return Reflect.ownKeys(t); },
    });
  } catch (e) { /* ignore */ }
})();
