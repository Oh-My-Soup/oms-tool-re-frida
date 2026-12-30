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

// Capture clean built-in intrinsics BEFORE any user `eval` can tamper with globals or prototypes.
const _ArrayProto = Array.prototype;
const _ObjectCreate = Object.create;
const _ObjectDefineProperty = Object.defineProperty;
const _ObjectPreventExtensions = Object.preventExtensions;
const _ObjectSetProtoOf = Object.setPrototypeOf;
const _ObjectGetOwnPropDesc = Object.getOwnPropertyDescriptor;
const _ObjectGetProtoOf = Object.getPrototypeOf;
const _ArrayBuffer = ArrayBuffer;
const _ArrayBufferProto = ArrayBuffer.prototype;
const _ArrayBufferByteLength = _ObjectGetOwnPropDesc(_ArrayBufferProto, 'byteLength').get;
const _Uint8Array = Uint8Array;
const _TypedArrayProto = _ObjectGetProtoOf(Uint8Array.prototype);
const _TypedArrayBuffer = _ObjectGetOwnPropDesc(_TypedArrayProto, 'buffer').get;
const _TypedArrayByteOffset = _ObjectGetOwnPropDesc(_TypedArrayProto, 'byteOffset').get;
const _TypedArrayByteLength = _ObjectGetOwnPropDesc(_TypedArrayProto, 'byteLength').get;
const _TypedArraySet = _TypedArrayProto.set;
const _DataViewProto = DataView.prototype;
const _DataViewBuffer = _ObjectGetOwnPropDesc(_DataViewProto, 'buffer').get;
const _DataViewByteOffset = _ObjectGetOwnPropDesc(_DataViewProto, 'byteOffset').get;
const _DataViewByteLength = _ObjectGetOwnPropDesc(_DataViewProto, 'byteLength').get;
const _Error = Error;
const _Map = Map;
const _Set = Set;
const _SetHas = Set.prototype.has;
const _SetAdd = Set.prototype.add;
const _SetDelete = Set.prototype.delete;
const _WeakMap = WeakMap;
const _WeakMapHas = WeakMap.prototype.has;
const _WeakMapGet = WeakMap.prototype.get;
const _WeakMapSet = WeakMap.prototype.set;
const _WeakSet = WeakSet;
const _WeakSetHas = WeakSet.prototype.has;
const _WeakSetAdd = WeakSet.prototype.add;
const _Promise = Promise;
const _Number = Number;
const _NumberIsFinite = Number.isFinite;
const _MathMax = Math.max;
const _MathMin = Math.min;
const _MathFloor = Math.floor;
const _String = String;
const _StringCharCodeAt = String.prototype.charCodeAt;
const _BigInt = typeof BigInt === 'function' ? BigInt : null;
const _BigIntToString = typeof BigInt === 'function' ? BigInt.prototype.toString : null;
const _NativePointer = typeof NativePointer === 'function' ? NativePointer : null;
const _NativePointerToString =
  _NativePointer && _NativePointer.prototype ? _NativePointer.prototype.toString : null;

const hooks = new _Map();
let nextHookId = 1;

function utf8ByteLenBounded(text, budget) {
  if (text.length > budget) return budget + 1;
  let bytes = 0;
  for (let idx = 0; idx < text.length; idx++) {
    const code = _StringCharCodeAt.call(text, idx);
    if (code < 0x20) {
      bytes += 6;
    } else if (code === 0x22 || code === 0x5c) {
      bytes += 2;
    } else if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && idx + 1 < text.length) {
      const next = _StringCharCodeAt.call(text, idx + 1);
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


function copyArrayBufferBytes(buf, byteOffset, byteLen) {
  const copy = new _ArrayBuffer(byteLen);
  if (byteLen > 0) {
    const dst = new _Uint8Array(copy);
    _TypedArraySet.call(dst, new _Uint8Array(buf, byteOffset, byteLen));
  }
  defineConstProp(copy, 'then', undefined);
  defineConstProp(copy, 'toJSON', undefined);
  return copy;
}


function defineConstProp(target, key, value) {
  const desc = _ObjectCreate(null);
  desc.value = value;
  desc.writable = false;
  desc.enumerable = false;
  desc.configurable = false;
  _ObjectDefineProperty(target, key, desc);
}

function hardenPromise(promise) {
  defineConstProp(promise, 'constructor', _Promise);
  function safeThen(onFulfilled, onRejected) {
    return hardenPromise(
      new _Promise((resolve, reject) => {
        (async () => {
          let fulfilled = false;
          let value;
          let reason;
          try {
            value = await promise;
            fulfilled = true;
          } catch (err) {
            reason = err;
          }
          if (fulfilled) {
            if (typeof onFulfilled === 'function') {
              try {
                resolve(onFulfilled(value));
              } catch (handlerErr) {
                reject(handlerErr);
              }
            } else {
              resolve(value);
            }
          } else if (typeof onRejected === 'function') {
            try {
              resolve(onRejected(reason));
            } catch (handlerErr) {
              reject(handlerErr);
            }
          } else {
            reject(reason);
          }
        })();
      })
    );
  }
  defineConstProp(promise, 'then', safeThen);
  defineConstProp(promise, 'catch', function safeCatch(onRejected) {
    return safeThen(undefined, onRejected);
  });
  return promise;
}

const safeResultStates = new _WeakMap();
const safeResultPromises = new _WeakSet();

function makeSafeStorage() {
  const storage = [];
  _ObjectSetProtoOf(storage, null);
  return storage;
}

function storeSafeEntry(storage, index, value) {
  storage[index] = value;
}

function makeSafeResultHandle(kind) {
  const state = _ObjectCreate(null);
  state.kind = kind;
  state.entries = makeSafeStorage();
  state.count = 0;
  const handle = _ObjectCreate(null);
  if (kind === 'object') {
    defineConstProp(handle, 'set', function setSafeResultField(key, value) {
      if (typeof key !== 'string') {
        throw new _Error('omsResult.object().set key must be a string');
      }
      if (state.count >= MAX_RESULT_NODES) {
        throw new _Error(`safe result work count exceeded cap ${MAX_RESULT_NODES}`);
      }
      const entry = _ObjectCreate(null);
      entry.key = key;
      entry.value = value;
      storeSafeEntry(state.entries, state.count++, entry);
      return handle;
    });
  } else {
    defineConstProp(handle, 'push', function pushSafeResultValue(value) {
      if (state.count >= MAX_RESULT_NODES) {
        throw new _Error(`safe result work count exceeded cap ${MAX_RESULT_NODES}`);
      }
      storeSafeEntry(state.entries, state.count++, value);
      return handle;
    });
  }
  defineConstProp(handle, 'then', undefined);
  defineConstProp(handle, 'toJSON', undefined);
  _ObjectPreventExtensions(handle);
  _WeakMapSet.call(safeResultStates, handle, state);
  return handle;
}

function tryCopyByteResult(item, depth, remaining, maxBytes, label) {
  let byteLen;
  let byteOffset = 0;
  let buffer = item;
  try {
    byteLen = _ArrayBufferByteLength.call(item);
  } catch (_) {
    byteLen = undefined;
  }
  if (byteLen === undefined) {
    try {
      byteLen = _DataViewByteLength.call(item);
      byteOffset = _DataViewByteOffset.call(item);
      buffer = _DataViewBuffer.call(item);
    } catch (_) {
      byteLen = undefined;
    }
  }
  if (byteLen === undefined) {
    try {
      byteLen = _TypedArrayByteLength.call(item);
      byteOffset = _TypedArrayByteOffset.call(item);
      buffer = _TypedArrayBuffer.call(item);
    } catch (_) {
      return undefined;
    }
  }
  if (depth > 0) {
    throw new _Error(`${label} nested byte buffer is rejected`);
  }
  const cost = byteLen * 5 + 4;
  if (cost > remaining) {
    throw new _Error(`${label} exceeded ${maxBytes} byte cap`);
  }
  return { value: copyArrayBufferBytes(buffer, byteOffset, byteLen), cost };
}

function prepareSafePromiseValue(value, label) {
  if (
    value === undefined ||
    value === null ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string' ||
    typeof value === 'bigint' ||
    _WeakMapHas.call(safeResultStates, value)
  ) {
    return value;
  }
  const bytes = tryCopyByteResult(value, 0, MAX_EVAL_RESULT_BYTES, MAX_EVAL_RESULT_BYTES, label);
  if (bytes !== undefined) return bytes.value;
  if (_NativePointerToString !== null) {
    try {
      return _NativePointerToString.call(value);
    } catch (_) {
      // Not a NativePointer.
    }
  }
  throw new _Error(
    `${label} object form is unsupported; use omsResult.object(), omsResult.array(), or byte buffers`
  );
}

function makeSafeResultPromise(executor) {
  if (typeof executor !== 'function') {
    throw new _Error('omsResult.promise executor must be a function');
  }
  const promise = hardenPromise(
    new _Promise((resolve, reject) => {
      executor(
        (value) => {
          try {
            resolve(prepareSafePromiseValue(value, 'eval result'));
          } catch (err) {
            reject(err);
          }
        },
        reject
      );
    })
  );
  _WeakSetAdd.call(safeResultPromises, promise);
  return promise;
}

const omsResult = _ObjectCreate(null);
defineConstProp(omsResult, 'object', function safeObjectResult() {
  return makeSafeResultHandle('object');
});
defineConstProp(omsResult, 'array', function safeArrayResult(length) {
  const handle = makeSafeResultHandle('array');
  if (length === undefined) return handle;
  if (
    typeof length !== 'number' ||
    !_NumberIsFinite(length) ||
    length < 0 ||
    _MathFloor(length) !== length
  ) {
    throw new _Error('omsResult.array length must be a non-negative integer');
  }
  if (length > MAX_RESULT_NODES) {
    throw new _Error(`safe result work count exceeded cap ${MAX_RESULT_NODES}`);
  }
  for (let idx = 0; idx < length; idx++) handle.push(null);
  return handle;
});
defineConstProp(omsResult, 'promise', makeSafeResultPromise);
defineConstProp(omsResult, 'resolve', function safeResolvedResult(value) {
  return makeSafeResultPromise((resolve) => resolve(value));
});
_ObjectPreventExtensions(omsResult);
defineConstProp(globalThis, 'omsResult', omsResult);

function boundSafePromise(promise, cap) {
  return hardenPromise(
    new _Promise((resolve, reject) => {
      (async () => {
        try {
          const resolved = await promise;
          resolve(measureAndValidateResult(resolved, cap));
        } catch (err) {
          reject(err);
        }
      })();
    })
  );
}

function measureAndValidateResult(value, maxBytes) {
  const state = { remaining: maxBytes, nodes: 0, ancestors: new _Set() };

  function consume(cost) {
    state.remaining -= cost;
    if (state.remaining < 0) {
      throw new _Error(`eval result exceeded ${maxBytes} byte cap`);
    }
  }

  function visit(item, depth) {
    if (depth > MAX_RESULT_DEPTH) {
      throw new _Error(`eval result nesting depth exceeded cap ${MAX_RESULT_DEPTH}`);
    }
    state.nodes++;
    if (state.nodes > MAX_RESULT_NODES) {
      throw new _Error(`eval result node count exceeded cap ${MAX_RESULT_NODES}`);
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
      consume(_NumberIsFinite(item) ? _String(item).length : 4);
      return item;
    }
    if (kind === 'bigint') {
      const abs = item < 0n ? -item : item;
      const maxBits = _MathMax(64, _MathMin(4096, state.remaining * 4));
      if (_BigInt !== null && abs >= (1n << _BigInt(maxBits))) {
        throw new _Error(`eval result exceeded ${maxBytes} byte cap`);
      }
      const text = _BigIntToString ? _BigIntToString.call(item) : item.toString();
      consume(text.length + 2);
      return text;
    }
    if (kind === 'string') {
      const len = utf8ByteLenBounded(item, _MathMax(0, state.remaining - 2));
      consume(len + 2);
      return item;
    }
    if (kind === 'symbol' || kind === 'function') {
      consume(4);
      return null;
    }

    if (_WeakMapHas.call(safeResultStates, item)) {
      if (_SetHas.call(state.ancestors, item)) {
        throw new _Error('eval result contains circular reference');
      }
      const safeState = _WeakMapGet.call(safeResultStates, item);
      _SetAdd.call(state.ancestors, item);
      try {
        consume(2);
        if (safeState.kind === 'array') {
          const out = [];
          _ObjectSetProtoOf(out, null);
          for (let idx = 0; idx < safeState.count; idx++) {
            if (idx > 0) consume(1);
            out[idx] = visit(safeState.entries[idx], depth + 1);
          }
          return out;
        }
        const out = _ObjectCreate(null);
        for (let idx = 0; idx < safeState.count; idx++) {
          if (idx > 0) consume(1);
          const entry = safeState.entries[idx];
          const keyBytes = utf8ByteLenBounded(entry.key, _MathMax(0, state.remaining - 3));
          consume(keyBytes + 3);
          out[entry.key] = visit(entry.value, depth + 1);
        }
        return out;
      } finally {
        _SetDelete.call(state.ancestors, item);
      }
    }

    const bytes = tryCopyByteResult(item, depth, state.remaining, maxBytes, 'eval result');
    if (bytes !== undefined) {
      consume(bytes.cost);
      return bytes.value;
    }
    if (_NativePointerToString !== null) {
      try {
        const ptrText = _NativePointerToString.call(item);
        consume(ptrText.length + 2);
        return ptrText;
      } catch (_) {
        // Not a NativePointer.
      }
    }
    throw new _Error(
      'eval result object form is unsupported; use omsResult.object(), omsResult.array(), or byte buffers'
    );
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
    const requested = _Number(maxBytes);
    const cap =
      _NumberIsFinite(requested) && requested >= 256
        ? _MathMin(_MathFloor(requested), MAX_EVAL_RESULT_BYTES)
        : MAX_EVAL_RESULT_BYTES;
    const result = (0, eval)(source);
    if (_WeakSetHas.call(safeResultPromises, result)) {
      return boundSafePromise(result, cap);
    }
    return measureAndValidateResult(result, cap);
  },
};
