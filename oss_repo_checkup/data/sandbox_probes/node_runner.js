'use strict';
// oss-repo-checkup P6 沙箱内的 Node 入口驱动（只在 bwrap 隔离环境里运行）。
// 模式 lifecycle <hook>：用 /bin/sh -c 运行 package.json 里该生命周期脚本（npm install 时会自动运行的 preinstall/install/postinstall）；
// 模式 main：require（失败时 import）package.json 的 main 入口，最多等待 waitMs 毫秒的异步行为。
const fs = require('fs');
const path = require('path');
const orig = process.__ossDdOrig || { spawnSync: require('child_process').spawnSync, env: process.env };
function note(o) { try { fs.appendFileSync('/work/_audit.jsonl', JSON.stringify(Object.assign({ rt: 'harness' }, o)) + '\n'); } catch (e) { /* ignore */ } }
const mode = process.argv[2];
let pkg = {};
try { pkg = JSON.parse(fs.readFileSync('/repo/package.json', 'utf8')); } catch (e) { note({ k: 'action', name: 'node:package.json', ok: false, err: 'parse' }); }
if (mode === 'lifecycle') {
  const hook = process.argv[3];
  const timeout = Number(process.argv[4] || 5000);
  const script = (pkg.scripts || {})[hook];
  if (typeof script === 'string') {
    const r = orig.spawnSync('/bin/sh', ['-c', script], { cwd: '/repo', stdio: 'ignore', timeout: timeout, env: orig.env, killSignal: 'SIGKILL' });
    note({ k: 'action', name: 'node:' + hook, ok: r.status === 0, err: r.error ? String(r.error.code || 'error') : (r.status === 0 ? null : 'exit ' + r.status) });
  }
} else if (mode === 'main') {
  const waitMs = Number(process.argv[3] || 3000);
  setTimeout(() => process.exit(0), waitMs).unref();
  const main = typeof pkg.main === 'string' ? pkg.main : 'index.js';
  const target = path.resolve('/repo', main);
  if (!target.startsWith('/repo/')) { note({ k: 'action', name: 'node:main', ok: false, err: 'outside' }); } else {
    try {
      require(target);
      note({ k: 'action', name: 'node:main', ok: true });
    } catch (e) {
      if (e && (e.code === 'ERR_REQUIRE_ESM' || e.code === 'ERR_REQUIRE_ASYNC_MODULE')) {
        import('file://' + target).then(() => note({ k: 'action', name: 'node:main', ok: true }), (e2) => note({ k: 'action', name: 'node:main', ok: false, err: String((e2 && e2.code) || (e2 && e2.name) || 'error') }));
      } else {
        note({ k: 'action', name: 'node:main', ok: false, err: String((e && e.code) || (e && e.name) || 'error') });
      }
    }
  }
}
