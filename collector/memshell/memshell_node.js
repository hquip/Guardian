(() => {
  const builtin = process.getBuiltinModule
    ? (name) => process.getBuiltinModule(name)
    : process.mainModule && ((name) => process.mainModule.require(name));
  if (!builtin) throw Error('Node built-in module loader unavailable');
  const http = builtin('http'), https = builtin('https'), Module = builtin('module');
  const fs = builtin('fs'), path = builtin('path'), native = process.binding('natives');
  const data = (obj, key) => obj == null ? undefined : Object.getOwnPropertyDescriptor(obj, key)?.value;
  const src = (fn) => Function.prototype.toString.call(fn);
  const hits = [];
  let limited = false, routerAccessor = false, steps = 0;
  const add = (msg) => {
    if (hits.length >= 64) limited = true;
    else if (!hits.includes(msg)) hits.push(msg);
  };
  const visit = () => ++steps <= 4096 || (limited = true, false);
  const dangerous = /\b(?:child_process|execSync|execFile(?:Sync)?|spawn(?:Sync)?|eval|Function)\s*(?:\(|['"])|\bvm\s*\.\s*runIn/;
  const callsExec = (source) => {
    for (const match of source.matchAll(/\bexec\s*\(/g)) {
      const prefix = source.slice(0, match.index).trimEnd();
      if (!prefix.endsWith('.') || /(?:^|[^\w$.])(?:child_process|childProcess)\s*\??\.$/.test(prefix)) return true;
    }
    return false;
  };
  const check = (fn, role) => {
    if (typeof fn !== 'function') return;
    const source = src(fn);
    if (source.length > 65536) limited = true;
    const sample = source.slice(0, 65536);
    if (dangerous.test(sample) || callsExec(sample) || /^function anonymous\s*\(/.test(source)) {
      add(role + ': ' + (data(fn, 'name') || '<anonymous>'));
    }
  };
  const seen = new Set();
  const stack = (items, label, depth) => {
    if (!Array.isArray(items) || seen.has(items)) return;
    if (depth > 16) { limited = true; return; }
    seen.add(items);
    for (const layer of items) {
      if (!visit()) return;
      const handle = data(layer, 'handle'), route = data(layer, 'route');
      const routePath = data(route, 'path');
      const role = typeof routePath === 'string' ? '路由 ' + routePath.slice(0, 160) : label;
      check(handle, role);
      stack(data(handle, 'stack'), role, depth + 1);
      stack(data(route, 'stack'), role, depth + 1);
    }
  };
  for (const server of process._getActiveHandles()) {
    if (!visit()) break;
    if (!(server instanceof http.Server) && !(server instanceof https.Server)) continue;
    for (const listener of builtin('events').EventEmitter.prototype.listeners.call(server, 'request')) {
      if (!visit()) break;
      check(listener, 'HTTP 请求监听器');
      const express4 = data(listener, '_router');
      // Express 5 keeps its router behind a lazy getter. Avoid invoking it.
      if (Object.getOwnPropertyDescriptor(listener, 'router')?.get) routerAccessor = true;
      stack(data(express4, 'stack'), 'Express 中间件', 0);
      stack(data(data(listener, 'router'), 'stack'), 'Express 中间件', 0);
      stack(data(listener, 'stack'), 'HTTP 路由栈', 0);
    }
  }
  for (const [label, fn, baseline] of [
    ['http.Server.prototype.emit', http.Server.prototype.emit, native.events],
    ['Module._load', Module._load, native['internal/modules/cjs/loader']],
    ['Module.prototype._compile', Module.prototype._compile, native['internal/modules/cjs/loader']]
  ]) {
    if (typeof fn !== 'function' || !baseline || !baseline.includes(src(fn))) {
      add('运行时钩子偏离内置实现: ' + label);
    }
  }
  for (const file of Object.keys(Module._cache)) {
    if (!visit()) break;
    if (!path.isAbsolute(file)) continue;
    if (/^\/(?:tmp|var\/tmp|dev\/shm)\//.test(path.normalize(file))) {
      add('临时目录中的 CommonJS 模块: ' + file);
      continue;
    }
    try { fs.statSync(file, {throwIfNoEntry: false}) || add('磁盘缺失的 CommonJS 模块: ' + file); }
    catch (_) { limited = true; }
  }
  return {hits, limited, routerAccessor};
})()
