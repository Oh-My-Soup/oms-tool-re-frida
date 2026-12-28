'use strict';

const MAX_LIST_LIMIT = 4096;
const MAX_READ_BYTES = 1024 * 1024;
const MAX_SCAN_BYTES = 16 * 1024 * 1024;
const MAX_WRITE_BYTES = 256 * 1024;
const MAX_HOOK_NARGS = 8;
const MAX_HOOKS_PER_SESSION = 128;
const MAX_HOOK_STRING_BYTES = 512;
const MAX_HOOK_STRING_UTF16_UNITS = 256;
const MAX_BACKTRACE_FRAMES = 16;
const MAX_FRAME_TEXT_CHARS = 256;
const MAX_EVAL_RESULT_BYTES = 64 * 1024;
const MAX_RESULT_DEPTH = 32;
const MAX_RESULT_NODES = 4096;

const hooks = new Map();
let nextHookId = 1;

function utf8ByteLenBounded(text, budget) {
  if (text.length > budget) return budget + 1;
  let bytes = 0;
  for (let idx = 0; idx < text.length; idx++) {
    const code = text.charCodeAt(idx);
    if (code < 0x20) {
      bytes += 6;
    } else if (code === 0x22 || code === 0x5c) {
      bytes += 2;
    } else if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && idx + 1 < text.length) {
      const next = text.charCodeAt(idx + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        idx++;
      } else {
        bytes += 6;
      }
    } else if (code >= 0xd800 && code <= 0xdfff) {
      bytes += 6;
    } else {
      bytes += 3;
    }
    if (bytes > budget) return budget + 1;
  }
  return bytes;
}

function measureAndValidateResult(value, maxBytes) {
  const state = { remaining: maxBytes, nodes: 0, ancestors: new Set() };

  function consume(cost) {
    state.remaining -= cost;
    if (state.remaining < 0) {
      throw new Error(`eval result exceeded ${maxBytes} byte cap`);
    }
  }

  function visit(item, depth) {
    if (depth > MAX_RESULT_DEPTH) {
      throw new Error(`eval result nesting depth exceeded cap ${MAX_RESULT_DEPTH}`);
    }
    state.nodes++;
    if (state.nodes > MAX_RESULT_NODES) {
      throw new Error(`eval result node count exceeded cap ${MAX_RESULT_NODES}`);
    }
    if (item === undefined || item === null) {
      consume(4);
      return null;
    }
    const kind = typeof item;
    if (kind === 'boolean') {
      consume(item ? 4 : 5);
      return item;
    }
    if (kind === 'number') {
      consume(Number.isFinite(item) ? String(item).length : 4);
      return item;
    }
    if (kind === 'bigint') {
      const abs = item < 0n ? -item : item;
      if (abs >= (1n << 4096n)) {
        throw new Error(`eval result exceeded ${maxBytes} byte cap`);
      }
      const text = item.toString();
      consume(text.length + 2);
      return text;
    }
    if (kind === 'string') {
      const len = utf8ByteLenBounded(item, Math.max(0, state.remaining - 2));
      consume(len + 2);
      return item;
    }
    if (kind === 'symbol' || kind === 'function') {
      consume(4);
      return null;
    }
    if (item instanceof Date) {
      const iso = Date.prototype.toISOString.call(item);
      consume(iso.length + 2);
      return iso;
    }
    if (typeof NativePointer !== 'undefined' && item instanceof NativePointer) {
      const ptrText = item.toString();
      consume(ptrText.length + 2);
      return ptrText;
    }
    if (typeof item.toJSON === 'function') {
      throw new Error('eval result with custom toJSON is rejected to prevent unbounded serialization');
    }
    if (item instanceof ArrayBuffer) {
      if (depth > 0) {
        throw new Error('eval result nested ArrayBuffer is rejected to prevent unbounded JSON expansion');
      }
      const cost = item.byteLength * 5 + 4;
      if (cost > state.remaining) {
        throw new Error(`eval result exceeded ${maxBytes} byte cap`);
      }
      consume(cost);
      return ArrayBuffer.prototype.slice.call(item, 0, item.byteLength);
    }
    if (ArrayBuffer.isView(item)) {
      if (depth > 0) {
        throw new Error('eval result nested TypedArray/DataView is rejected to prevent unbounded JSON expansion');
      }
      const cost = item.byteLength * 5 + 4;
      if (cost > state.remaining) {
        throw new Error(`eval result exceeded ${maxBytes} byte cap`);
      }
      consume(cost);
      return ArrayBuffer.prototype.slice.call(item.buffer, item.byteOffset, item.byteOffset + item.byteLength);
    }
    if (state.ancestors.has(item)) {
      throw new Error('eval result contains circular reference');
    }
    if (Array.isArray(item)) {
      if (item.length > MAX_RESULT_NODES || item.length > state.remaining) {
        throw new Error(`eval result exceeded ${maxBytes} byte cap`);
      }
      state.ancestors.add(item);
      try {
        consume(2);
        const out = [];
        for (let idx = 0; idx < item.length; idx++) {
          if (idx > 0) consume(1);
          out.push(visit(item[idx], depth + 1));
        }
        return out;
      } finally {
        state.ancestors.delete(item);
      }
    }
    if (item instanceof Error) {
      const errName = typeof item.name === 'string' ? item.name.slice(0, 128) : 'Error';
      const msg = typeof item.message === 'string' ? item.message : 'Error';
      const nameBytes = utf8ByteLenBounded(errName, Math.max(0, state.remaining - 24));
      consume(nameBytes + 12);
      const msgBytes = utf8ByteLenBounded(msg, Math.max(0, state.remaining - 12));
      consume(msgBytes + 12);
      const errOut = Object.create(null);
      errOut.name = errName;
      errOut.message = msg;
      return errOut;
    }
    if (item instanceof Map || item instanceof Set) {
      if (item.size > state.remaining) {
        throw new Error(`eval result exceeded ${maxBytes} byte cap`);
      }
      throw new Error('eval result Map/Set must be converted to a bounded plain array or object');
    }
    const keys = Object.keys(item);
    if (keys.length > MAX_RESULT_NODES || keys.length * 4 > state.remaining) {
      throw new Error(`eval result exceeded ${maxBytes} byte cap`);
    }
    state.ancestors.add(item);
    try {
      consume(2);
      const out = Object.create(null);
      for (let idx = 0; idx < keys.length; idx++) {
        if (idx > 0) consume(1);
        const key = keys[idx];
        const keyBytes = utf8ByteLenBounded(key, Math.max(0, state.remaining - 3));
        consume(keyBytes + 3);
        const propVal = item[key];
        if (typeof propVal === 'undefined' || typeof propVal === 'function' || typeof propVal === 'symbol') {
          continue;
        }
        out[key] = visit(propVal, depth + 1);
      }
      return out;
    } finally {
      state.ancestors.delete(item);
    }
  }

  return visit(value, 0);
}

function clampLimit(limit, hardCap) {
  const cap = hardCap || MAX_LIST_LIMIT;
  const parsed = Number(limit);
  if (!Number.isFinite(parsed) || parsed <= 0) return cap;
  return Math.min(Math.floor(parsed), cap);
}

function hex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function unhex(text) {
  if (typeof text !== 'string' || text.length > MAX_WRITE_BYTES * 3) {
    throw new Error(`write payload exceeds ${MAX_WRITE_BYTES} byte cap`);
  }
  const clean = text.replace(/[\s:]/g, '');
  if (clean.length === 0 || clean.length % 2 !== 0) {
    throw new Error('hex payload must have a non-empty even number of digits');
  }
  const byteLen = clean.length / 2;
  if (byteLen > MAX_WRITE_BYTES) {
    throw new Error(`write payload exceeds ${MAX_WRITE_BYTES} byte cap`);
  }
  const bytes = new Array(byteLen);
  for (let i = 0; i < clean.length; i += 2) {
    const byte = parseInt(clean.substr(i, 2), 16);
    if (Number.isNaN(byte)) throw new Error('invalid hex payload');
    bytes[i / 2] = byte;
  }
  return bytes;
}

function readBoundedUtf8(address, maxBytes) {
  if (!address || address.isNull()) return null;
  let len = 0;
  while (len < maxBytes) {
    if (address.add(len).readU8() === 0) break;
    len++;
  }
  if (len === 0) return '';
  if (len === maxBytes) {
    let cont = 0;
    while (cont < 3 && len > 0 && (address.add(len - 1).readU8() & 0xc0) === 0x80) {
      len--;
      cont++;
    }
    if (len > 0) {
      const lead = address.add(len - 1).readU8();
      const expected =
        (lead & 0x80) === 0
          ? 1
          : (lead & 0xe0) === 0xc0
            ? 2
            : (lead & 0xf0) === 0xe0
              ? 3
              : (lead & 0xf8) === 0xf0
                ? 4
                : 0;
      if (expected > 0 && cont + 1 === expected) {
        len += cont;
      } else if (expected > 1 && cont + 1 < expected) {
        len--;
      } else if (cont > 0) {
        len += cont;
      }
    }
  }
  if (len <= 0) return '';
  return address.readUtf8String(len);
}

function readBoundedUtf16(address, maxUnits) {
  if (!address || address.isNull()) return null;
  let units = 0;
  while (units < maxUnits) {
    if (address.add(units * 2).readU16() === 0) break;
    units++;
  }
  if (units === 0) return '';
  return address.readUtf16String(units);
}

function describeModule(m) {
  return { name: m.name, base: m.base.toString(), size: m.size, path: m.path };
}

function matches(text, filter) {
  return !filter || text.toLowerCase().includes(filter.toLowerCase());
}

function resolveTarget(spec) {
  const trimmed = String(spec).trim();
  if (/^(0x)?[0-9a-f]+$/i.test(trimmed) && /[0-9]/.test(trimmed)) {
    const p = ptr(trimmed.startsWith('0x') ? trimmed : '0x' + trimmed);
    if (!p.isNull()) return p;
  }
  if (trimmed.includes('!')) {
    const idx = trimmed.indexOf('!');
    const moduleName = trimmed.slice(0, idx);
    const symbol = trimmed.slice(idx + 1);
    const mod = Process.findModuleByName(moduleName);
    if (mod === null) throw new Error(`module not found: ${moduleName}`);
    const direct = mod.findExportByName(symbol);
    if (direct !== null) return direct;
    const found = mod.enumerateSymbols().find(s => s.name === symbol);
    if (found) return found.address;
    throw new Error(`symbol not found in ${moduleName}: ${symbol}`);
  }
  const global = Module.findGlobalExportByName(trimmed);
  if (global !== null) return global;
  try {
    const sym = DebugSymbol.fromName(trimmed);
    if (sym && !sym.address.isNull()) return sym.address;
  } catch (_e) {
  }
  throw new Error(`could not resolve: ${spec}`);
}

function symbolFor(address) {
  try {
    const sym = DebugSymbol.fromAddress(address);
    return sym && sym.name ? sym.name : undefined;
  } catch (_e) {
    return undefined;
  }
}

rpc.exports = {
  modules(filter, limit) {
    const cap = clampLimit(limit, MAX_LIST_LIMIT);
    const out = [];
    for (const m of Process.enumerateModules()) {
      if (!matches(m.name, filter) && !matches(m.path || '', filter)) continue;
      out.push(describeModule(m));
      if (out.length >= cap) break;
    }
    return out;
  },

  exports(moduleName, filter, limit) {
    const cap = clampLimit(limit, MAX_LIST_LIMIT);
    const mod = Process.findModuleByName(moduleName);
    if (mod === null) throw new Error(`module not found: ${moduleName}`);
    const out = [];
    for (const e of mod.enumerateExports()) {
      if (!matches(e.name, filter)) continue;
      out.push({ type: e.type, name: e.name, address: e.address.toString() });
      if (out.length >= cap) break;
    }
    return out;
  },

  symbols(moduleName, filter, limit) {
    const cap = clampLimit(limit, MAX_LIST_LIMIT);
    const mod = Process.findModuleByName(moduleName);
    if (mod === null) throw new Error(`module not found: ${moduleName}`);
    const out = [];
    for (const s of mod.enumerateSymbols()) {
      if (!matches(s.name, filter)) continue;
      out.push({ type: s.type, name: s.name, address: s.address.toString() });
      if (out.length >= cap) break;
    }
    return out;
  },

  ranges(protection, limit) {
    const cap = clampLimit(limit, MAX_LIST_LIMIT);
    const out = [];
    for (const r of Process.enumerateRanges(protection || 'r--')) {
      const entry = { base: r.base.toString(), size: r.size, protection: r.protection };
      if (r.file && r.file.path) entry.path = r.file.path;
      out.push(entry);
      if (out.length >= cap) break;
    }
    return out;
  },

  threads() {
    const out = [];
    for (const t of Process.enumerateThreads()) {
      out.push({ id: t.id, state: t.state });
      if (out.length >= MAX_LIST_LIMIT) break;
    }
    return out;
  },

  resolve(spec) {
    const address = resolveTarget(spec);
    return { spec: String(spec), address: address.toString(), symbol: symbolFor(address) };
  },

  read(spec, size) {
    const byteCount = Math.floor(Number(size));
    if (!Number.isFinite(byteCount) || byteCount <= 0 || byteCount > MAX_READ_BYTES) {
      throw new Error(`read size ${size} out of bounds (1..=${MAX_READ_BYTES})`);
    }
    const address = resolveTarget(spec);
    const buffer = address.readByteArray(byteCount);
    if (buffer === null) throw new Error(`unreadable memory at ${address}`);
    return { address: address.toString(), size: byteCount, hex: hex(buffer) };
  },

  write(spec, hexPayload) {
    const address = resolveTarget(spec);
    const bytes = unhex(hexPayload);
    address.writeByteArray(bytes);
    return { address: address.toString(), size: bytes.length };
  },

  scan(spec, size, pattern, limit) {
    const byteCount = Math.floor(Number(size));
    if (!Number.isFinite(byteCount) || byteCount <= 0 || byteCount > MAX_SCAN_BYTES) {
      throw new Error(`scan size ${size} out of bounds (1..=${MAX_SCAN_BYTES})`);
    }
    const address = resolveTarget(spec);
    const cap = clampLimit(limit, MAX_LIST_LIMIT);
    return new Promise((resolve, reject) => {
      const out = [];
      let settled = false;
      Memory.scan(address, byteCount, pattern, {
        onMatch(matchAddress, matchSize) {
          if (settled) return 'stop';
          out.push({ address: matchAddress.toString(), size: matchSize });
          if (out.length >= cap) {
            settled = true;
            resolve(out);
            return 'stop';
          }
          return undefined;
        },
        onError(reason) {
          if (!settled) {
            settled = true;
            reject(new Error(String(reason)));
          }
        },
        onComplete() {
          if (!settled) {
            settled = true;
            resolve(out);
          }
        },
      });
    });
  },

  hook(spec, options) {
    if (hooks.size >= MAX_HOOKS_PER_SESSION) {
      throw new Error(`session reached max hook limit (${MAX_HOOKS_PER_SESSION})`);
    }
    const opts = options || {};
    const address = resolveTarget(spec);
    const id = String(nextHookId++);
    const nargs = Math.max(0, Math.min(opts.nargs || 0, MAX_HOOK_NARGS));
    const stringArgs = Array.isArray(opts.strings) ? opts.strings.slice(0, MAX_HOOK_NARGS) : [];
    const wantBacktrace = opts.backtrace === true;
    const wantRetval = opts.retval !== false;
    const label = String(spec).slice(0, 512);

    const listener = Interceptor.attach(address, {
      onEnter(args) {
        const record = { hook: id, spec: label, phase: 'enter', thread: this.threadId };
        if (nargs > 0) {
          record.args = [];
          for (let i = 0; i < nargs; i++) {
            const value = args[i];
            const entry = { index: i, value: value.toString() };
            if (stringArgs.includes(i)) {
              try {
                const decoded = readBoundedUtf8(value, MAX_HOOK_STRING_BYTES);
                if (decoded !== null) entry.utf8 = decoded;
              } catch (_e) {
                try {
                  const decoded16 = readBoundedUtf16(value, MAX_HOOK_STRING_UTF16_UNITS);
                  if (decoded16 !== null) entry.utf16 = decoded16;
                } catch (_e2) {
                }
              }
            }
            record.args.push(entry);
          }
        }
        if (wantBacktrace) {
          record.backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE)
            .slice(0, MAX_BACKTRACE_FRAMES)
            .map(a => {
              const s = DebugSymbol.fromAddress(a);
              const text = s && s.name ? `${a} ${s.name}` : a.toString();
              return text.slice(0, MAX_FRAME_TEXT_CHARS);
            });
        }
        send({ __oms_hook: true, ...record });
      },
      onLeave(retval) {
        if (!wantRetval) return;
        send({ __oms_hook: true, hook: id, spec: label, phase: 'leave', retval: retval.toString() });
      },
    });

    hooks.set(id, { listener, spec: label, address: address.toString() });
    return { id, spec: label, address: address.toString(), symbol: symbolFor(address) };
  },

  unhook(id) {
    const entry = hooks.get(String(id));
    if (!entry) throw new Error(`unknown hook: ${id}`);
    entry.listener.detach();
    hooks.delete(String(id));
    return { id: String(id) };
  },

  hooks() {
    return Array.from(hooks.entries())
      .slice(0, MAX_HOOKS_PER_SESSION)
      .map(([id, e]) => ({ id, spec: e.spec, address: e.address }));
  },

  evaluate(source, maxBytes) {
    const requested = Number(maxBytes);
    const cap =
      Number.isFinite(requested) && requested >= 256
        ? Math.min(Math.floor(requested), MAX_EVAL_RESULT_BYTES)
        : MAX_EVAL_RESULT_BYTES;
    const result = (0, eval)(source);
    if (
      result !== null &&
      (typeof result === 'object' || typeof result === 'function') &&
      typeof result.then === 'function'
    ) {
      return Promise.resolve(result).then(resolved => measureAndValidateResult(resolved, cap));
    }
    return measureAndValidateResult(result, cap);
  },
};
