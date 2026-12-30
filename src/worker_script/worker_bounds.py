class WorkerError(Exception):
    """Operational failure reported to the host without a traceback."""


class FrameLimitError(WorkerError):
    """Raised when an inbound or outbound NDJSON frame exceeds configured byte limits."""


def _bounded_json_dumps(value: Any, max_bytes: int) -> str:
    encoder = json.JSONEncoder(default=str, separators=(",", ":"))
    chunks: list[str] = []
    total_bytes = 0
    for chunk in encoder.iterencode(value):
        chunk_bytes = len(chunk.encode("utf-8"))
        total_bytes += chunk_bytes
        if total_bytes > max_bytes:
            raise FrameLimitError(f"serialized JSON exceeded {max_bytes} byte cap")
        chunks.append(chunk)
    return "".join(chunks)


def _utf8_byte_len_bounded(text: str, budget: int) -> int:
    """Measure worst-case JSON-escaped UTF-8 encoded length without allocating bytes."""
    if len(text) > budget:
        return budget + 1
    total = 0
    for ch in text:
        code = ord(ch)
        if code < 0x20:
            total += 6
        elif code in (0x22, 0x5C):
            total += 2
        elif code <= 0x7F:
            total += 1
        elif code <= 0x7FF:
            total += 2
        elif 0xD800 <= code <= 0xDFFF:
            total += 6
        elif code <= 0xFFFF:
            total += 3
        else:
            total += 4
        if total > budget:
            return budget + 1
    return total


def _check_result_bounds(value: Any, max_bytes: int, label: str = "RPC") -> None:
    """Enforce pre-allocation byte, depth, node, and cycle bounds BEFORE JSON encoding."""
    remaining = max_bytes
    nodes = 0
    ancestors: set[int] = set()

    def consume(cost: int) -> None:
        nonlocal remaining
        remaining -= cost
        if remaining < 0:
            raise WorkerError(f"{label} result exceeded {max_bytes} byte cap")

    def visit(item: Any, depth: int) -> None:
        nonlocal nodes
        if depth > HARD_MAX_RESULT_DEPTH:
            raise WorkerError(f"{label} result nesting depth exceeded cap {HARD_MAX_RESULT_DEPTH}")
        nodes += 1
        if nodes > HARD_MAX_RESULT_NODES:
            raise WorkerError(f"{label} result node count exceeded cap {HARD_MAX_RESULT_NODES}")

        if item is None:
            consume(4)
            return
        if isinstance(item, bool):
            consume(4 if item else 5)
            return
        if isinstance(item, int):
            if item == 0:
                consume(1)
            else:
                # Upper-bound decimal digit count in O(1) without allocating str(huge_int).
                bits = item.bit_length()
                approx_digits = (bits * 302) // 1000 + 2
                if approx_digits > remaining:
                    raise WorkerError(f"{label} result exceeded {max_bytes} byte cap")
                consume(approx_digits)
            return
        if isinstance(item, float):
            consume(24)
            return
        if isinstance(item, str):
            byte_len = _utf8_byte_len_bounded(item, max(0, remaining - 2))
            consume(byte_len + 2)
            return
        if isinstance(item, (bytes, bytearray, memoryview)):
            # Account for worst-case JSON-escaped `str(bytes)` expansion (`\x00` -> `\\x00`).
            raw_cost = len(item) * 5 + 4
            if raw_cost > remaining:
                raise WorkerError(f"{label} result exceeded {max_bytes} byte cap")
            consume(raw_cost)
            return
        if isinstance(item, (list, tuple)):
            obj_id = id(item)
            if obj_id in ancestors:
                raise WorkerError(f"{label} result contains circular reference")
            count = len(item)
            if count > HARD_MAX_RESULT_NODES or count > remaining:
                raise WorkerError(f"{label} result exceeded {max_bytes} byte cap")
            ancestors.add(obj_id)
            try:
                consume(2)
                for idx, elem in enumerate(item):
                    if idx > 0:
                        consume(1)
                    visit(elem, depth + 1)
            finally:
                ancestors.discard(obj_id)
            return
        if isinstance(item, dict):
            obj_id = id(item)
            if obj_id in ancestors:
                raise WorkerError(f"{label} result contains circular reference")
            count = len(item)
            if count > HARD_MAX_RESULT_NODES or count * 4 > remaining:
                raise WorkerError(f"{label} result exceeded {max_bytes} byte cap")
            ancestors.add(obj_id)
            try:
                consume(2)
                for idx, (key, val) in enumerate(item.items()):
                    if idx > 0:
                        consume(1)
                    key_str = key if isinstance(key, str) else str(key)
                    key_bytes = _utf8_byte_len_bounded(key_str, max(0, remaining - 3))
                    consume(key_bytes + 3)
                    visit(val, depth + 1)
            finally:
                ancestors.discard(obj_id)
            return
        # Unknown fallback object: check length hint if available before str().
        try:
            hint_len = len(item)
            if hint_len > remaining:
                raise WorkerError(f"{label} result exceeded {max_bytes} byte cap")
        except TypeError:
            pass
        text = str(item)
        byte_len = _utf8_byte_len_bounded(text, max(0, remaining - 2))
        consume(byte_len + 2)

    visit(value, 0)


def _check_json_depth(value: Any, max_depth: int, depth: int = 0) -> None:
    if depth > max_depth:
        raise WorkerError(f"call_args nesting depth exceeds cap {max_depth}")
    if isinstance(value, list):
        for item in value:
            _check_json_depth(item, max_depth, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise WorkerError("call_args object keys must be strings")
            _check_json_depth(item, max_depth, depth + 1)


def _validate_call_args(args: Any) -> list[Any]:
    if args is None:
        return []
    if not isinstance(args, list):
        raise WorkerError("call args must be a JSON array")
    if len(args) > HARD_MAX_CALL_ARGS:
        raise WorkerError(f"call args count {len(args)} exceeds cap {HARD_MAX_CALL_ARGS}")
    _check_json_depth(args, HARD_MAX_CALL_ARG_DEPTH)
    _check_result_bounds(args, HARD_MAX_CALL_ARGS_BYTES, "call_args")
    return args


def _wrap_user_rpc_script(source: str, max_result_bytes: int) -> str:
    """Install a trap-free RPC result surface before executing untrusted script source."""
    cap = max(256, min(int(max_result_bytes), HARD_MAX_RPC_RESULT_BYTES))
    prelude = (
        r"""
;(function(__omsGlobal) {
  'use strict';
  const __OMS_MAX_RPC_BYTES = __OMS_CAP__;
  const __OMS_MAX_DEPTH = __OMS_DEPTH__;
  const __OMS_MAX_NODES = __OMS_NODES__;
  const __omsObjectCreate = Object.create;
  const __omsDefineProperty = Object.defineProperty;
  const __omsPreventExtensions = Object.preventExtensions;
  const __omsSetProtoOf = Object.setPrototypeOf;
  const __omsGetOwnPropDesc = Object.getOwnPropertyDescriptor;
  const __omsGetProtoOf = Object.getPrototypeOf;
  const __omsHasOwn = Object.prototype.hasOwnProperty;
  const __omsReflectApply = Reflect.apply;
  const __omsReflectDefineProperty = Reflect.defineProperty;
  const __omsArrayBuffer = ArrayBuffer;
  const __omsArrayBufferProto = ArrayBuffer.prototype;
  const __omsArrayBufferByteLength =
    __omsGetOwnPropDesc(__omsArrayBufferProto, 'byteLength').get;
  const __omsUint8Array = Uint8Array;
  const __omsTypedArrayProto = __omsGetProtoOf(Uint8Array.prototype);
  const __omsTypedArrayBuffer = __omsGetOwnPropDesc(__omsTypedArrayProto, 'buffer').get;
  const __omsTypedArrayByteOffset =
    __omsGetOwnPropDesc(__omsTypedArrayProto, 'byteOffset').get;
  const __omsTypedArrayByteLength =
    __omsGetOwnPropDesc(__omsTypedArrayProto, 'byteLength').get;
  const __omsTypedArraySet = __omsTypedArrayProto.set;
  const __omsDataViewProto = DataView.prototype;
  const __omsDataViewBuffer = __omsGetOwnPropDesc(__omsDataViewProto, 'buffer').get;
  const __omsDataViewByteOffset =
    __omsGetOwnPropDesc(__omsDataViewProto, 'byteOffset').get;
  const __omsDataViewByteLength =
    __omsGetOwnPropDesc(__omsDataViewProto, 'byteLength').get;
  const __omsError = Error;
  const __omsSet = Set;
  const __omsSetHas = Set.prototype.has;
  const __omsSetAdd = Set.prototype.add;
  const __omsSetDelete = Set.prototype.delete;
  const __omsWeakMap = WeakMap;
  const __omsWeakMapHas = WeakMap.prototype.has;
  const __omsWeakMapGet = WeakMap.prototype.get;
  const __omsWeakMapSet = WeakMap.prototype.set;
  const __omsWeakSet = WeakSet;
  const __omsWeakSetHas = WeakSet.prototype.has;
  const __omsWeakSetAdd = WeakSet.prototype.add;
  const __omsPromise = Promise;
  const __omsNumberIsFinite = Number.isFinite;
  const __omsString = String;
  const __omsStringCharCodeAt = String.prototype.charCodeAt;
  const __omsMathMax = Math.max;
  const __omsMathFloor = Math.floor;
  const __omsNativePointer = typeof NativePointer === 'function' ? NativePointer : null;
  const __omsNativePointerToString =
    __omsNativePointer && __omsNativePointer.prototype
      ? __omsNativePointer.prototype.toString
      : null;
  const __omsProxy = typeof Proxy === 'function' ? Proxy : null;
  const __omsSafeStates = new __omsWeakMap();
  const __omsSafePromises = new __omsWeakSet();
  const __omsWrappedFns = new __omsWeakSet();

  function __omsUtf8Bounded(text, budget) {
    if (text.length > budget) return budget + 1;
    let bytes = 0;
    for (let idx = 0; idx < text.length; idx++) {
      const code = __omsStringCharCodeAt.call(text, idx);
      if (code < 0x20) bytes += 6;
      else if (code === 0x22 || code === 0x5c) bytes += 2;
      else if (code <= 0x7f) bytes += 1;
      else if (code <= 0x7ff) bytes += 2;
      else if (code >= 0xd800 && code <= 0xdbff && idx + 1 < text.length) {
        const next = __omsStringCharCodeAt.call(text, idx + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          idx++;
        } else {
          bytes += 6;
        }
      } else if (code >= 0xd800 && code <= 0xdfff) bytes += 6;
      else bytes += 3;
      if (bytes > budget) return budget + 1;
    }
    return bytes;
  }

  function __omsDefineConst(target, key, value) {
    const desc = __omsObjectCreate(null);
    desc.value = value;
    desc.writable = false;
    desc.enumerable = false;
    desc.configurable = false;
    __omsDefineProperty(target, key, desc);
  }

  function __omsCopyBytes(buffer, byteOffset, byteLen) {
    const copy = new __omsArrayBuffer(byteLen);
    if (byteLen > 0) {
      const dst = new __omsUint8Array(copy);
      __omsTypedArraySet.call(
        dst,
        new __omsUint8Array(buffer, byteOffset, byteLen)
      );
    }
    __omsDefineConst(copy, 'then', undefined);
    __omsDefineConst(copy, 'toJSON', undefined);
    return copy;
  }

  function __omsTryCopyBytes(item, depth, remaining, maxBytes) {
    let byteLen;
    let byteOffset = 0;
    let buffer = item;
    try {
      byteLen = __omsArrayBufferByteLength.call(item);
    } catch (_) {
      byteLen = undefined;
    }
    if (byteLen === undefined) {
      try {
        byteLen = __omsDataViewByteLength.call(item);
        byteOffset = __omsDataViewByteOffset.call(item);
        buffer = __omsDataViewBuffer.call(item);
      } catch (_) {
        byteLen = undefined;
      }
    }
    if (byteLen === undefined) {
      try {
        byteLen = __omsTypedArrayByteLength.call(item);
        byteOffset = __omsTypedArrayByteOffset.call(item);
        buffer = __omsTypedArrayBuffer.call(item);
      } catch (_) {
        return undefined;
      }
    }
    if (depth > 0) {
      throw new __omsError('rpc result nested byte buffer is rejected');
    }
    const cost = byteLen * 5 + 4;
    if (cost > remaining) {
      throw new __omsError('rpc result exceeded ' + maxBytes + ' byte cap');
    }
    return { value: __omsCopyBytes(buffer, byteOffset, byteLen), cost };
  }

  function __omsHardenPromise(promise) {
    __omsDefineConst(promise, 'constructor', __omsPromise);
    function safeThen(onFulfilled, onRejected) {
      return __omsHardenPromise(new __omsPromise((resolve, reject) => {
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
      }));
    }
    __omsDefineConst(promise, 'then', safeThen);
    __omsDefineConst(promise, 'catch', function safeCatch(onRejected) {
      return safeThen(undefined, onRejected);
    });
    return promise;
  }

  function __omsMakeStorage() {
    const storage = [];
    __omsSetProtoOf(storage, null);
    return storage;
  }

  function __omsStore(storage, index, value) {
    storage[index] = value;
  }

  function __omsMakeSafeHandle(kind) {
    const state = __omsObjectCreate(null);
    state.kind = kind;
    state.entries = __omsMakeStorage();
    state.count = 0;
    const handle = __omsObjectCreate(null);
    if (kind === 'object') {
      __omsDefineConst(handle, 'set', function setSafeField(key, value) {
        if (typeof key !== 'string') {
          throw new __omsError('omsResult.object().set key must be a string');
        }
        if (state.count >= __OMS_MAX_NODES) {
          throw new __omsError(
            'safe result work count exceeded cap ' + __OMS_MAX_NODES
          );
        }
        const entry = __omsObjectCreate(null);
        entry.key = key;
        entry.value = value;
        __omsStore(state.entries, state.count++, entry);
        return handle;
      });
    } else {
      __omsDefineConst(handle, 'push', function pushSafeValue(value) {
        if (state.count >= __OMS_MAX_NODES) {
          throw new __omsError(
            'safe result work count exceeded cap ' + __OMS_MAX_NODES
          );
        }
        __omsStore(state.entries, state.count++, value);
        return handle;
      });
    }
    __omsDefineConst(handle, 'then', undefined);
    __omsDefineConst(handle, 'toJSON', undefined);
    __omsPreventExtensions(handle);
    __omsWeakMapSet.call(__omsSafeStates, handle, state);
    return handle;
  }

  function __omsPreparePromiseValue(value) {
    if (
      value === undefined ||
      value === null ||
      typeof value === 'boolean' ||
      typeof value === 'number' ||
      typeof value === 'string' ||
      __omsWeakMapHas.call(__omsSafeStates, value)
    ) {
      return value;
    }
    if (typeof value === 'bigint') {
      throw new __omsError('rpc result bigint is not JSON serializable');
    }
    const bytes = __omsTryCopyBytes(
      value,
      0,
      __OMS_MAX_RPC_BYTES,
      __OMS_MAX_RPC_BYTES
    );
    if (bytes !== undefined) return bytes.value;
    if (__omsNativePointerToString !== null) {
      try {
        return __omsNativePointerToString.call(value);
      } catch (_) {
        // Not a NativePointer.
      }
    }
    throw new __omsError(
      'rpc result object form is unsupported; use omsResult.object(), ' +
      'omsResult.array(), or byte buffers'
    );
  }

  function __omsMakeSafePromise(executor) {
    if (typeof executor !== 'function') {
      throw new __omsError('omsResult.promise executor must be a function');
    }
    const promise = __omsHardenPromise(
      new __omsPromise((resolve, reject) => {
        executor(
          (value) => {
            try {
              resolve(__omsPreparePromiseValue(value));
            } catch (err) {
              reject(err);
            }
          },
          reject
        );
      })
    );
    __omsWeakSetAdd.call(__omsSafePromises, promise);
    return promise;
  }

  const omsResult = __omsObjectCreate(null);
  __omsDefineConst(omsResult, 'object', function safeObjectResult() {
    return __omsMakeSafeHandle('object');
  });
  __omsDefineConst(omsResult, 'array', function safeArrayResult(length) {
    const handle = __omsMakeSafeHandle('array');
    if (length === undefined) return handle;
    if (
      typeof length !== 'number' ||
      !__omsNumberIsFinite(length) ||
      length < 0 ||
      __omsMathFloor(length) !== length
    ) {
      throw new __omsError(
        'omsResult.array length must be a non-negative integer'
      );
    }
    if (length > __OMS_MAX_NODES) {
      throw new __omsError(
        'safe result work count exceeded cap ' + __OMS_MAX_NODES
      );
    }
    for (let idx = 0; idx < length; idx++) handle.push(null);
    return handle;
  });
  __omsDefineConst(omsResult, 'promise', __omsMakeSafePromise);
  __omsDefineConst(omsResult, 'resolve', function safeResolvedResult(value) {
    return __omsMakeSafePromise((resolve) => resolve(value));
  });
  __omsPreventExtensions(omsResult);
  __omsDefineConst(__omsGlobal, 'omsResult', omsResult);

  function __omsBoundResult(value, maxBytes) {
    const state = {
      remaining: maxBytes,
      nodes: 0,
      ancestors: new __omsSet()
    };

    function consume(cost) {
      state.remaining -= cost;
      if (state.remaining < 0) {
        throw new __omsError(
          'rpc result exceeded ' + maxBytes + ' byte cap'
        );
      }
    }

    function visit(item, depth) {
      if (depth > __OMS_MAX_DEPTH) {
        throw new __omsError(
          'rpc result nesting depth exceeded cap ' + __OMS_MAX_DEPTH
        );
      }
      state.nodes++;
      if (state.nodes > __OMS_MAX_NODES) {
        throw new __omsError(
          'rpc result node count exceeded cap ' + __OMS_MAX_NODES
        );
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
        consume(
          __omsNumberIsFinite(item) ? __omsString(item).length : 4
        );
        return item;
      }
      if (kind === 'bigint') {
        throw new __omsError('rpc result bigint is not JSON serializable');
      }
      if (kind === 'string') {
        const len = __omsUtf8Bounded(
          item,
          __omsMathMax(0, state.remaining - 2)
        );
        consume(len + 2);
        return item;
      }
      if (kind === 'symbol' || kind === 'function') {
        consume(4);
        return null;
      }

      if (__omsWeakMapHas.call(__omsSafeStates, item)) {
        if (__omsSetHas.call(state.ancestors, item)) {
          throw new __omsError('rpc result contains circular reference');
        }
        const safeState = __omsWeakMapGet.call(__omsSafeStates, item);
        __omsSetAdd.call(state.ancestors, item);
        try {
          consume(2);
          if (safeState.kind === 'array') {
            const out = [];
            __omsSetProtoOf(out, null);
            for (let idx = 0; idx < safeState.count; idx++) {
              if (idx > 0) consume(1);
              out[idx] = visit(safeState.entries[idx], depth + 1);
            }
            return out;
          }
          const out = __omsObjectCreate(null);
          for (let idx = 0; idx < safeState.count; idx++) {
            if (idx > 0) consume(1);
            const entry = safeState.entries[idx];
            const keyBytes = __omsUtf8Bounded(
              entry.key,
              __omsMathMax(0, state.remaining - 3)
            );
            consume(keyBytes + 3);
            out[entry.key] = visit(entry.value, depth + 1);
          }
          return out;
        } finally {
          __omsSetDelete.call(state.ancestors, item);
        }
      }

      const bytes = __omsTryCopyBytes(
        item,
        depth,
        state.remaining,
        maxBytes
      );
      if (bytes !== undefined) {
        consume(bytes.cost);
        return bytes.value;
      }
      if (__omsNativePointerToString !== null) {
        try {
          const ptrText = __omsNativePointerToString.call(item);
          consume(ptrText.length + 2);
          return ptrText;
        } catch (_) {
          // Not a NativePointer.
        }
      }
      throw new __omsError(
        'rpc result object form is unsupported; use omsResult.object(), ' +
        'omsResult.array(), or byte buffers'
      );
    }

    return visit(value, 0);
  }

  function __omsBoundSafePromise(promise, maxBytes) {
    return __omsHardenPromise(
      new __omsPromise((resolve, reject) => {
        (async () => {
          try {
            resolve(__omsBoundResult(await promise, maxBytes));
          } catch (err) {
            reject(err);
          }
        })();
      })
    );
  }

  function __omsWrapFn(fn) {
    if (__omsWeakSetHas.call(__omsWrappedFns, fn)) return fn;
    const wrapped = function __omsBoundedRpc(...args) {
      const out = __omsReflectApply(fn, this, args);
      if (__omsWeakSetHas.call(__omsSafePromises, out)) {
        return __omsBoundSafePromise(out, __OMS_MAX_RPC_BYTES);
      }
      return __omsBoundResult(out, __OMS_MAX_RPC_BYTES);
    };
    __omsWeakSetAdd.call(__omsWrappedFns, wrapped);
    return wrapped;
  }

  if (typeof rpc !== 'undefined' && rpc && typeof rpc === 'object') {
    const exportsTarget = __omsObjectCreate(null);
    __omsDefineConst(
      exportsTarget,
      'hasOwnProperty',
      function safeHasOwnProperty(key) {
        return __omsHasOwn.call(exportsTarget, key);
      }
    );
    if (__omsProxy === null) {
      throw new __omsError('Proxy support is required for bounded rpc.exports');
    }
    const exportsProxy = new __omsProxy(exportsTarget, {
      set(target, prop, value) {
        if (prop === 'hasOwnProperty') {
          throw new __omsError(
            'overwriting hasOwnProperty on rpc.exports is forbidden'
          );
        }
        if (typeof prop !== 'string') {
          throw new __omsError('rpc.exports keys must be strings');
        }
        return __omsReflectDefineProperty(target, prop, {
          value: typeof value === 'function' ? __omsWrapFn(value) : value,
          enumerable: true,
          configurable: true,
          writable: true
        });
      },
      defineProperty(target, prop, desc) {
        if (prop === 'hasOwnProperty') {
          throw new __omsError(
            'overwriting hasOwnProperty on rpc.exports is forbidden'
          );
        }
        if (typeof prop !== 'string') {
          throw new __omsError('rpc.exports keys must be strings');
        }
        if ('get' in desc || 'set' in desc) {
          throw new __omsError(
            'accessor properties on rpc.exports are forbidden'
          );
        }
        const nextDesc = __omsObjectCreate(null);
        nextDesc.value =
          typeof desc.value === 'function'
            ? __omsWrapFn(desc.value)
            : desc.value;
        nextDesc.enumerable = desc.enumerable === true;
        nextDesc.configurable = desc.configurable !== false;
        nextDesc.writable = desc.writable !== false;
        return __omsReflectDefineProperty(target, prop, nextDesc);
      },
      setPrototypeOf() {
        throw new __omsError('mutating rpc.exports prototype is forbidden');
      }
    });
    __omsDefineProperty(rpc, 'exports', {
      configurable: false,
      enumerable: true,
      get() {
        return exportsProxy;
      },
      set(nextValue) {
        if (nextValue !== exportsProxy) {
          throw new __omsError(
            'assigning rpc.exports objects is forbidden; ' +
            'register methods with rpc.exports.name = function'
          );
        }
      }
    });
  }

  (function() {
"""
        .replace("__OMS_CAP__", str(cap))
        .replace("__OMS_DEPTH__", str(HARD_MAX_RESULT_DEPTH))
        .replace("__OMS_NODES__", str(HARD_MAX_RESULT_NODES))
    )
    postlude = r"""
  }).call(__omsGlobal);
})(typeof globalThis !== 'undefined' ? globalThis : this);
"""
    return prelude + source + postlude
