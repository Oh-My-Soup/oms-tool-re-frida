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
    """Wrap a user script so every sync/async rpc.exports return value is validated
    against pre-allocation byte, depth, node, and cycle caps INSIDE the target JS runtime
    BEFORE Frida IPC serialization or Python/JSON allocation."""
    cap = max(256, min(int(max_result_bytes), HARD_MAX_RPC_RESULT_BYTES))
    prelude = (
        ";(function(__omsGlobal) {\n"
        f"  const __OMS_MAX_RPC_BYTES = {cap};\n"
        f"  const __OMS_MAX_DEPTH = {HARD_MAX_RESULT_DEPTH};\n"
        f"  const __OMS_MAX_NODES = {HARD_MAX_RESULT_NODES};\n"
        "  const __omsWrappedFns = new WeakSet();\n"
        "  function __omsUtf8Bounded(text, budget) {\n"
        "    if (text.length > budget) return budget + 1;\n"
        "    let bytes = 0;\n"
        "    for (let idx = 0; idx < text.length; idx++) {\n"
        "      const code = text.charCodeAt(idx);\n"
        "      if (code < 0x20) bytes += 6;\n"
        "      else if (code === 0x22 || code === 0x5c) bytes += 2;\n"
        "      else if (code <= 0x7f) bytes += 1;\n"
        "      else if (code <= 0x7ff) bytes += 2;\n"
        "      else if (code >= 0xd800 && code <= 0xdbff && idx + 1 < text.length) {\n"
        "        const next = text.charCodeAt(idx + 1);\n"
        "        if (next >= 0xdc00 && next <= 0xdfff) { bytes += 4; idx++; }\n"
        "        else bytes += 6;\n"
        "      } else if (code >= 0xd800 && code <= 0xdfff) bytes += 6;\n"
        "      else bytes += 3;\n"
        "      if (bytes > budget) return budget + 1;\n"
        "    }\n"
        "    return bytes;\n"
        "  }\n"
        "  function __omsBoundResult(value, maxBytes) {\n"
        "    const state = { remaining: maxBytes, nodes: 0, ancestors: new Set() };\n"
        "    function consume(cost) {\n"
        "      state.remaining -= cost;\n"
        "      if (state.remaining < 0) throw new Error('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "    }\n"
        "    function visit(item, depth) {\n"
        "      if (depth > __OMS_MAX_DEPTH) throw new Error('rpc result nesting depth exceeded cap ' + __OMS_MAX_DEPTH);\n"
        "      state.nodes++;\n"
        "      if (state.nodes > __OMS_MAX_NODES) throw new Error('rpc result node count exceeded cap ' + __OMS_MAX_NODES);\n"
        "      if (item === undefined || item === null) { consume(4); return null; }\n"
        "      const kind = typeof item;\n"
        "      if (kind === 'boolean') { consume(item ? 4 : 5); return item; }\n"
        "      if (kind === 'number') { consume(Number.isFinite(item) ? String(item).length : 4); return item; }\n"
        "      if (kind === 'bigint') { throw new Error('rpc result bigint is not JSON serializable'); }\n"
        "      if (kind === 'string') {\n"
        "        const len = __omsUtf8Bounded(item, Math.max(0, state.remaining - 2));\n"
        "        consume(len + 2); return item;\n"
        "      }\n"
        "      if (kind === 'symbol' || kind === 'function') { consume(4); return null; }\n"
        "      if (item instanceof Date) {\n"
        "        const iso = Date.prototype.toISOString.call(item);\n"
        "        consume(iso.length + 2); return iso;\n"
        "      }\n"
        "      if (typeof NativePointer !== 'undefined' && item instanceof NativePointer) {\n"
        "        const ptrText = item.toString();\n"
        "        consume(ptrText.length + 2); return ptrText;\n"
        "      }\n"
        "      if (typeof item.toJSON === 'function') {\n"
        "        throw new Error('rpc result with custom toJSON is rejected to prevent unbounded serialization');\n"
        "      }\n"
        "      if (item instanceof ArrayBuffer) {\n"
        "        if (depth > 0) throw new Error('rpc result nested ArrayBuffer is rejected to prevent unbounded JSON expansion');\n"
        "        const cost = item.byteLength * 5 + 4;\n"
        "        if (cost > state.remaining) throw new Error('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "        consume(cost); return ArrayBuffer.prototype.slice.call(item, 0, item.byteLength);\n"
        "      }\n"
        "      if (ArrayBuffer.isView(item)) {\n"
        "        if (depth > 0) throw new Error('rpc result nested TypedArray/DataView is rejected to prevent unbounded JSON expansion');\n"
        "        const cost = item.byteLength * 5 + 4;\n"
        "        if (cost > state.remaining) throw new Error('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "        consume(cost); return ArrayBuffer.prototype.slice.call(item.buffer, item.byteOffset, item.byteOffset + item.byteLength);\n"
        "      }\n"
        "      if (state.ancestors.has(item)) throw new Error('rpc result contains circular reference');\n"
        "      if (Array.isArray(item)) {\n"
        "        if (item.length > __OMS_MAX_NODES || item.length > state.remaining) throw new Error('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "        state.ancestors.add(item);\n"
        "        try {\n"
        "          consume(2);\n"
        "          const out = [];\n"
        "          for (let idx = 0; idx < item.length; idx++) {\n"
        "            if (idx > 0) consume(1);\n"
        "            out.push(visit(item[idx], depth + 1));\n"
        "          }\n"
        "          return out;\n"
        "        } finally { state.ancestors.delete(item); }\n"
        "      }\n"
        "      const keys = Object.keys(item);\n"
        "      if (keys.length > __OMS_MAX_NODES || keys.length * 4 > state.remaining) throw new Error('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "      state.ancestors.add(item);\n"
        "      try {\n"
        "        consume(2);\n"
        "        const out = Object.create(null);\n"
        "        for (let idx = 0; idx < keys.length; idx++) {\n"
        "          if (idx > 0) consume(1);\n"
        "          const key = keys[idx];\n"
        "          const keyBytes = __omsUtf8Bounded(key, Math.max(0, state.remaining - 3));\n"
        "          consume(keyBytes + 3);\n"
        "          const propVal = item[key];\n"
        "          if (typeof propVal === 'undefined' || typeof propVal === 'function' || typeof propVal === 'symbol') continue;\n"
        "          out[key] = visit(propVal, depth + 1);\n"
        "        }\n"
        "        return out;\n"
        "      } finally { state.ancestors.delete(item); }\n"
        "    }\n"
        "    return visit(value, 0);\n"
        "  }\n"
        "  function __omsWrapFn(fn) {\n"
        "    if (__omsWrappedFns.has(fn)) return fn;\n"
        "    const wrapped = function __omsBoundedRpc(...args) {\n"
        "      const out = fn.apply(this, args);\n"
        "      if (out !== null && (typeof out === 'object' || typeof out === 'function') && typeof out.then === 'function') {\n"
        "        return Promise.resolve(out).then(resolved => __omsBoundResult(resolved, __OMS_MAX_RPC_BYTES));\n"
        "      }\n"
        "      return __omsBoundResult(out, __OMS_MAX_RPC_BYTES);\n"
        "    };\n"
        "    __omsWrappedFns.add(wrapped);\n"
        "    return wrapped;\n"
        "  }\n"
        "  function __omsWrapExports(target) {\n"
        "    if (!target || typeof target !== 'object') return target;\n"
        "    const copy = Object.create(null);\n"
        "    for (const key of Object.keys(target)) {\n"
        "      const val = target[key];\n"
        "      copy[key] = typeof val === 'function' ? __omsWrapFn(val) : val;\n"
        "    }\n"
        "    if (typeof Proxy === 'function') {\n"
        "      return new Proxy(copy, {\n"
        "        set(obj, prop, val) {\n"
        "          obj[prop] = typeof val === 'function' ? __omsWrapFn(val) : val;\n"
        "          return true;\n"
        "        },\n"
        "        defineProperty(obj, prop, desc) {\n"
        "          if (desc && typeof desc === 'object') {\n"
        "            if ('get' in desc || 'set' in desc) {\n"
        "              throw new Error('accessor properties on rpc.exports are forbidden');\n"
        "            }\n"
        "            if ('value' in desc && typeof desc.value === 'function') {\n"
        "              const nextDesc = Object.assign({}, desc, { value: __omsWrapFn(desc.value) });\n"
        "              return Reflect.defineProperty(obj, prop, nextDesc);\n"
        "            }\n"
        "          }\n"
        "          return Reflect.defineProperty(obj, prop, desc);\n"
        "        },\n"
        "        setPrototypeOf() {\n"
        "          throw new Error('mutating rpc.exports prototype is forbidden');\n"
        "        },\n"
        "      });\n"
        "    }\n"
        "    return copy;\n"
        "  }\n"
        "  if (typeof rpc !== 'undefined' && rpc && typeof rpc === 'object') {\n"
        "    let __omsCurrentExports = __omsWrapExports(rpc.exports || Object.create(null));\n"
        "    const __omsDesc = Object.getOwnPropertyDescriptor(rpc, 'exports');\n"
        "    if (!__omsDesc || __omsDesc.configurable !== false) {\n"
        "      Object.defineProperty(rpc, 'exports', {\n"
        "        configurable: false,\n"
        "        enumerable: true,\n"
        "        get() { return __omsCurrentExports; },\n"
        "        set(nextVal) { __omsCurrentExports = __omsWrapExports(nextVal); },\n"
        "      });\n"
        "    } else if (rpc.exports && typeof rpc.exports === 'object') {\n"
        "      rpc.exports = __omsCurrentExports;\n"
        "    }\n"
        "  }\n"
        "  (function() {\n"
    )
    postlude = (
        "\n  }).call(__omsGlobal);\n"
        "  if (typeof rpc !== 'undefined' && rpc && rpc.exports && typeof rpc.exports === 'object') {\n"
        "    rpc.exports = __omsWrapExports(rpc.exports);\n"
        "  }\n"
        "})(typeof globalThis !== 'undefined' ? globalThis : this);\n"
    )
    return prelude + source + postlude
