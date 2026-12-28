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
        "  const __omsObjectKeys = Object.keys;\n"
        "  const __omsObjectCreate = Object.create;\n"
        "  const __omsObjectProto = Object.prototype;\n"
        "  const __omsObjectAssign = Object.assign;\n"
        "  const __omsHasOwn = Object.prototype.hasOwnProperty;\n"
        "  const __omsGetOwnPropDesc = Object.getOwnPropertyDescriptor;\n"
        "  const __omsGetProtoOf = Object.getPrototypeOf;\n"
        "  const __omsDefineProperty = Object.defineProperty;\n"
        "  const __omsReflectDefineProperty = Reflect.defineProperty;\n"
        "  const __omsReflectApply = Reflect.apply;\n"
        "  const __omsArrayIsArray = Array.isArray;\n"
        "  const __omsArrayProto = Array.prototype;\n"
        "  const __omsArrayBuffer = ArrayBuffer;\n"
        "  const __omsArrayBufferProto = ArrayBuffer.prototype;\n"
        "  const __omsArrayBufferIsView = ArrayBuffer.isView;\n"
        "  const __omsArrayBufferByteLength = __omsGetOwnPropDesc(__omsArrayBufferProto, 'byteLength').get;\n"
        "  const __omsUint8Array = Uint8Array;\n"
        "  const __omsTypedArrayProto = __omsGetProtoOf(Uint8Array.prototype);\n"
        "  const __omsTypedArrayBuffer = __omsGetOwnPropDesc(__omsTypedArrayProto, 'buffer').get;\n"
        "  const __omsTypedArrayByteOffset = __omsGetOwnPropDesc(__omsTypedArrayProto, 'byteOffset').get;\n"
        "  const __omsTypedArrayByteLength = __omsGetOwnPropDesc(__omsTypedArrayProto, 'byteLength').get;\n"
        "  const __omsTypedArraySet = __omsTypedArrayProto.set;\n"
        "  const __omsDataViewProto = DataView.prototype;\n"
        "  const __omsDataViewBuffer = __omsGetOwnPropDesc(__omsDataViewProto, 'buffer').get;\n"
        "  const __omsDataViewByteOffset = __omsGetOwnPropDesc(__omsDataViewProto, 'byteOffset').get;\n"
        "  const __omsDataViewByteLength = __omsGetOwnPropDesc(__omsDataViewProto, 'byteLength').get;\n"
        "  const __omsDate = Date;\n"
        "  const __omsDateToISOString = Date.prototype.toISOString;\n"
        "  const __omsError = Error;\n"
        "  const __omsMap = Map;\n"
        "  const __omsSet = Set;\n"
        "  const __omsSetHas = Set.prototype.has;\n"
        "  const __omsSetAdd = Set.prototype.add;\n"
        "  const __omsSetDelete = Set.prototype.delete;\n"
        "  const __omsWeakSetHas = WeakSet.prototype.has;\n"
        "  const __omsWeakSetAdd = WeakSet.prototype.add;\n"
        "  const __omsPromise = Promise;\n"
        "  const __omsNumberIsFinite = Number.isFinite;\n"
        "  const __omsString = String;\n"
        "  const __omsStringCharCodeAt = String.prototype.charCodeAt;\n"
        "  const __omsStringSlice = String.prototype.slice;\n"
        "  const __omsMathMax = Math.max;\n"
        "  const __omsNativePointer = typeof NativePointer === 'function' ? NativePointer : null;\n"
        "  const __omsNativePointerToString = __omsNativePointer && __omsNativePointer.prototype ? __omsNativePointer.prototype.toString : null;\n"
        "  const __omsProxy = typeof Proxy === 'function' ? Proxy : null;\n"
        "  const __omsWrappedFns = new WeakSet();\n"
        "  function __omsUtf8Bounded(text, budget) {\n"
        "    if (text.length > budget) return budget + 1;\n"
        "    let bytes = 0;\n"
        "    for (let idx = 0; idx < text.length; idx++) {\n"
        "      const code = __omsStringCharCodeAt.call(text, idx);\n"
        "      if (code < 0x20) bytes += 6;\n"
        "      else if (code === 0x22 || code === 0x5c) bytes += 2;\n"
        "      else if (code <= 0x7f) bytes += 1;\n"
        "      else if (code <= 0x7ff) bytes += 2;\n"
        "      else if (code >= 0xd800 && code <= 0xdbff && idx + 1 < text.length) {\n"
        "        const next = __omsStringCharCodeAt.call(text, idx + 1);\n"
        "        if (next >= 0xdc00 && next <= 0xdfff) { bytes += 4; idx++; }\n"
        "        else bytes += 6;\n"
        "      } else if (code >= 0xd800 && code <= 0xdfff) bytes += 6;\n"
        "      else bytes += 3;\n"
        "      if (bytes > budget) return budget + 1;\n"
        "    }\n"
        "    return bytes;\n"
        "  }\n"
        "  function __omsHasProto(val, targetProto) {\n"
        "    let cursor = __omsGetProtoOf(val);\n"
        "    let hops = 0;\n"
        "    while (cursor !== null && cursor !== undefined) {\n"
        "      if (cursor === targetProto) return true;\n"
        "      if (++hops >= 32) return false;\n"
        "      cursor = __omsGetProtoOf(cursor);\n"
        "    }\n"
        "    return false;\n"
        "  }\n"
        "  function __omsCopyArrayBufferBytes(buf, byteOffset, byteLen) {\n"
        "    const copy = new __omsArrayBuffer(byteLen);\n"
        "    if (byteLen > 0) {\n"
        "      const dst = new __omsUint8Array(copy);\n"
        "      __omsTypedArraySet.call(dst, new __omsUint8Array(buf, byteOffset, byteLen));\n"
        "    }\n"
        "    return copy;\n"
        "  }\n"
        "  const __omsArrayElemDesc = __omsObjectCreate(null);\n"
        "  __omsArrayElemDesc.value = undefined;\n"
        "  __omsArrayElemDesc.enumerable = true;\n"
        "  __omsArrayElemDesc.writable = true;\n"
        "  __omsArrayElemDesc.configurable = true;\n"
        "  function __omsDefineConstProp(target, key, value) {\n"
        "    const desc = __omsObjectCreate(null);\n"
        "    desc.value = value;\n"
        "    desc.writable = false;\n"
        "    desc.enumerable = false;\n"
        "    desc.configurable = false;\n"
        "    __omsDefineProperty(target, key, desc);\n"
        "  }\n"
        "  function __omsHardenPromise(promise) {\n"
        "    __omsDefineConstProp(promise, 'constructor', __omsPromise);\n"
        "    function safeThen(onFulfilled, onRejected) {\n"
        "      return __omsHardenPromise(new __omsPromise((resolve, reject) => {\n"
        "        (async () => {\n"
        "          let fulfilled = false;\n"
        "          let value;\n"
        "          let reason;\n"
        "          try { value = await promise; fulfilled = true; } catch (err) { reason = err; }\n"
        "          if (fulfilled) {\n"
        "            if (typeof onFulfilled === 'function') {\n"
        "              try { resolve(onFulfilled(value)); } catch (handlerErr) { reject(handlerErr); }\n"
        "            } else { resolve(value); }\n"
        "          } else if (typeof onRejected === 'function') {\n"
        "            try { resolve(onRejected(reason)); } catch (handlerErr) { reject(handlerErr); }\n"
        "          } else { reject(reason); }\n"
        "        })();\n"
        "      }));\n"
        "    }\n"
        "    __omsDefineConstProp(promise, 'then', safeThen);\n"
        "    __omsDefineConstProp(promise, 'catch', function safeCatch(onRejected) { return safeThen(undefined, onRejected); });\n"
        "    return promise;\n"
        "  }\n"
        "  function __omsBoundThenable(thenable, maxBytes) {\n"
        "    return __omsHardenPromise(new __omsPromise((resolve, reject) => {\n"
        "      (async () => {\n"
        "        try {\n"
        "          const resolved = await thenable;\n"
        "          const validated = __omsBoundResult(resolved, maxBytes);\n"
        "          if (__omsIsSafeThenable(validated)) {\n"
        "            throw new __omsError('rpc result resolved to a thenable object');\n"
        "          }\n"
        "          resolve(validated);\n"
        "        } catch (err) {\n"
        "          reject(err);\n"
        "        }\n"
        "      })();\n"
        "    }));\n"
        "  }\n"
        "  function __omsLookupPropDesc(obj, key) {\n"
        "    let cursor = obj;\n"
        "    let hops = 0;\n"
        "    while (cursor !== null && cursor !== undefined) {\n"
        "      if (hops >= 32) throw new __omsError('rpc result prototype chain depth exceeded cap 32');\n"
        "      const desc = __omsGetOwnPropDesc(cursor, key);\n"
        "      if (desc !== undefined) return desc;\n"
        "      cursor = __omsGetProtoOf(cursor);\n"
        "      hops++;\n"
        "    }\n"
        "    return undefined;\n"
        "  }\n"
        "  function __omsHasToJson(obj) {\n"
        "    const desc = __omsLookupPropDesc(obj, 'toJSON');\n"
        "    return desc !== undefined && ('get' in desc || 'set' in desc || typeof desc.value === 'function');\n"
        "  }\n"
        "  function __omsIsSafeThenable(val) {\n"
        "    if (val === null || (typeof val !== 'object' && typeof val !== 'function')) return false;\n"
        "    const desc = __omsLookupPropDesc(val, 'then');\n"
        "    if (desc === undefined) return false;\n"
        "    if ('get' in desc || 'set' in desc) {\n"
        "      throw new __omsError('rpc result with accessor then property is rejected to prevent lazy unbounded allocation');\n"
        "    }\n"
        "    return typeof desc.value === 'function';\n"
        "  }\n"
        "  function __omsBoundResult(value, maxBytes) {\n"
        "    const state = { remaining: maxBytes, nodes: 0, ancestors: new __omsSet() };\n"
        "    const standardProtos = __omsGetProtoOf(__omsArrayProto) === __omsObjectProto && __omsGetProtoOf(__omsObjectProto) === null;\n"
        "    let arrayProtoHasToJson = -1;\n"
        "    let objectProtoHasToJson = -1;\n"
        "    let producedArray = false;\n"
        "    let producedArrayBuffer = false;\n"
        "    function consume(cost) {\n"
        "      state.remaining -= cost;\n"
        "      if (state.remaining < 0) throw new __omsError('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "    }\n"
        "    function visit(item, depth) {\n"
        "      if (depth > __OMS_MAX_DEPTH) throw new __omsError('rpc result nesting depth exceeded cap ' + __OMS_MAX_DEPTH);\n"
        "      state.nodes++;\n"
        "      if (state.nodes > __OMS_MAX_NODES) throw new __omsError('rpc result node count exceeded cap ' + __OMS_MAX_NODES);\n"
        "      if (item === undefined || item === null) { consume(4); return null; }\n"
        "      const kind = typeof item;\n"
        "      if (kind === 'boolean') { consume(item ? 4 : 5); return item; }\n"
        "      if (kind === 'number') { consume(__omsNumberIsFinite(item) ? __omsString(item).length : 4); return item; }\n"
        "      if (kind === 'bigint') { throw new __omsError('rpc result bigint is not JSON serializable'); }\n"
        "      if (kind === 'string') {\n"
        "        const len = __omsUtf8Bounded(item, __omsMathMax(0, state.remaining - 2));\n"
        "        consume(len + 2); return item;\n"
        "      }\n"
        "      if (kind === 'symbol' || kind === 'function') { consume(4); return null; }\n"
        "      const proto = __omsGetProtoOf(item);\n"
        "      const isStdArrayProto = standardProtos && proto === __omsArrayProto;\n"
        "      const isStdObjectProto = standardProtos && proto === __omsObjectProto;\n"
        "      if (!isStdArrayProto && !isStdObjectProto) {\n"
        "        if (item instanceof __omsDate) {\n"
        "          const iso = __omsDateToISOString.call(item);\n"
        "          consume(iso.length + 2); return iso;\n"
        "        }\n"
        "        if (__omsNativePointer !== null && item instanceof __omsNativePointer) {\n"
        "          const ptrText = __omsNativePointerToString ? __omsNativePointerToString.call(item) : __omsString(item);\n"
        "          consume(ptrText.length + 2); return ptrText;\n"
        "        }\n"
        "      }\n"
        "      if (isStdArrayProto) {\n"
        "        const ownToJson = __omsGetOwnPropDesc(item, 'toJSON');\n"
        "        if (ownToJson !== undefined ? ('get' in ownToJson || 'set' in ownToJson || typeof ownToJson.value === 'function') : (arrayProtoHasToJson === -1 ? (arrayProtoHasToJson = __omsHasToJson(__omsArrayProto) ? 1 : 0) : arrayProtoHasToJson) === 1) {\n"
        "          throw new __omsError('rpc result with custom toJSON is rejected to prevent unbounded serialization');\n"
        "        }\n"
        "      } else if (isStdObjectProto) {\n"
        "        const ownToJson = __omsGetOwnPropDesc(item, 'toJSON');\n"
        "        if (ownToJson !== undefined ? ('get' in ownToJson || 'set' in ownToJson || typeof ownToJson.value === 'function') : (objectProtoHasToJson === -1 ? (objectProtoHasToJson = __omsHasToJson(__omsObjectProto) ? 1 : 0) : objectProtoHasToJson) === 1) {\n"
        "          throw new __omsError('rpc result with custom toJSON is rejected to prevent unbounded serialization');\n"
        "        }\n"
        "      } else if (__omsHasToJson(item)) {\n"
        "        throw new __omsError('rpc result with custom toJSON is rejected to prevent unbounded serialization');\n"
        "      }\n"
        "      if (__omsSetHas.call(state.ancestors, item)) throw new __omsError('rpc result contains circular reference');\n"
        "      if (__omsArrayIsArray(item)) {\n"
        "        const arrLen = item.length;\n"
        "        if (typeof arrLen !== 'number' || arrLen < 0 || arrLen > __OMS_MAX_NODES || arrLen > state.remaining) throw new __omsError('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "        __omsSetAdd.call(state.ancestors, item);\n"
        "        try {\n"
        "          consume(2);\n"
        "          producedArray = true;\n"
        "          const out = [];\n"
        "          for (let idx = 0; idx < arrLen; idx++) {\n"
        "            if (idx > 0) consume(1);\n"
        "            const elemDesc = __omsGetOwnPropDesc(item, idx);\n"
        "            if (elemDesc !== undefined && ('get' in elemDesc || 'set' in elemDesc)) {\n"
        "              throw new __omsError('rpc result with accessor property is rejected to prevent lazy unbounded allocation');\n"
        "            }\n"
        "            const elemVal = elemDesc !== undefined ? elemDesc.value : undefined;\n"
        "            const visited = visit(elemVal, depth + 1);\n"
        "            __omsArrayElemDesc.value = visited;\n"
        "            __omsDefineProperty(out, idx, __omsArrayElemDesc);\n"
        "            __omsArrayElemDesc.value = undefined;\n"
        "          }\n"
        "          return out;\n"
        "        } finally { __omsArrayElemDesc.value = undefined; __omsSetDelete.call(state.ancestors, item); }\n"
        "      }\n"
        "      if (__omsHasProto(item, __omsArrayBufferProto)) {\n"
        "        if (depth > 0) throw new __omsError('rpc result nested ArrayBuffer is rejected to prevent unbounded JSON expansion');\n"
        "        const byteLen = __omsArrayBufferByteLength.call(item);\n"
        "        const cost = byteLen * 5 + 4;\n"
        "        if (cost > state.remaining) throw new __omsError('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "        consume(cost); producedArrayBuffer = true; return __omsCopyArrayBufferBytes(item, 0, byteLen);\n"
        "      }\n"
        "      if (__omsArrayBufferIsView(item)) {\n"
        "        if (depth > 0) throw new __omsError('rpc result nested TypedArray/DataView is rejected to prevent unbounded JSON expansion');\n"
        "        const isDv = __omsHasProto(item, __omsDataViewProto);\n"
        "        const byteLen = isDv ? __omsDataViewByteLength.call(item) : __omsTypedArrayByteLength.call(item);\n"
        "        const byteOffset = isDv ? __omsDataViewByteOffset.call(item) : __omsTypedArrayByteOffset.call(item);\n"
        "        const buf = isDv ? __omsDataViewBuffer.call(item) : __omsTypedArrayBuffer.call(item);\n"
        "        const cost = byteLen * 5 + 4;\n"
        "        if (cost > state.remaining) throw new __omsError('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "        consume(cost); producedArrayBuffer = true; return __omsCopyArrayBufferBytes(buf, byteOffset, byteLen);\n"
        "      }\n"
        "      if (item instanceof __omsError) {\n"
        "        const nameDesc = __omsLookupPropDesc(item, 'name');\n"
        "        if (nameDesc !== undefined && ('get' in nameDesc || 'set' in nameDesc)) {\n"
        "          throw new __omsError('rpc result with accessor property is rejected to prevent lazy unbounded allocation');\n"
        "        }\n"
        "        const msgDesc = __omsLookupPropDesc(item, 'message');\n"
        "        if (msgDesc !== undefined && ('get' in msgDesc || 'set' in msgDesc)) {\n"
        "          throw new __omsError('rpc result with accessor property is rejected to prevent lazy unbounded allocation');\n"
        "        }\n"
        "        const rawName = nameDesc !== undefined ? nameDesc.value : 'Error';\n"
        "        const rawMsg = msgDesc !== undefined ? msgDesc.value : 'Error';\n"
        "        const errName = typeof rawName === 'string' ? __omsStringSlice.call(rawName, 0, 128) : 'Error';\n"
        "        const msg = typeof rawMsg === 'string' ? rawMsg : 'Error';\n"
        "        const nameBytes = __omsUtf8Bounded(errName, __omsMathMax(0, state.remaining - 24));\n"
        "        consume(nameBytes + 12);\n"
        "        const msgBytes = __omsUtf8Bounded(msg, __omsMathMax(0, state.remaining - 12));\n"
        "        consume(msgBytes + 12);\n"
        "        const errOut = __omsObjectCreate(null);\n"
        "        errOut.name = errName;\n"
        "        errOut.message = msg;\n"
        "        return errOut;\n"
        "      }\n"
        "      if (item instanceof __omsMap || item instanceof __omsSet) {\n"
        "        throw new __omsError('rpc result Map/Set must be converted to a bounded plain array or object');\n"
        "      }\n"
        "      const keys = __omsObjectKeys(item);\n"
        "      if (keys.length > __OMS_MAX_NODES || keys.length * 4 > state.remaining) throw new __omsError('rpc result exceeded ' + maxBytes + ' byte cap');\n"
        "      __omsSetAdd.call(state.ancestors, item);\n"
        "      try {\n"
        "        consume(2);\n"
        "        const out = __omsObjectCreate(null);\n"
        "        for (let idx = 0; idx < keys.length; idx++) {\n"
        "          if (idx > 0) consume(1);\n"
        "          const key = keys[idx];\n"
        "          const keyBytes = __omsUtf8Bounded(key, __omsMathMax(0, state.remaining - 3));\n"
        "          consume(keyBytes + 3);\n"
        "          const propDesc = __omsGetOwnPropDesc(item, key);\n"
        "          if (propDesc !== undefined && ('get' in propDesc || 'set' in propDesc)) {\n"
        "            throw new __omsError('rpc result with accessor property is rejected to prevent lazy unbounded allocation');\n"
        "          }\n"
        "          const propVal = propDesc !== undefined ? propDesc.value : undefined;\n"
        "          if (typeof propVal === 'undefined' || typeof propVal === 'function' || typeof propVal === 'symbol') continue;\n"
        "          out[key] = visit(propVal, depth + 1);\n"
        "        }\n"
        "        return out;\n"
        "      } finally { __omsSetDelete.call(state.ancestors, item); }\n"
        "    }\n"
        "    const validated = visit(value, 0);\n"
        "    if (producedArray) {\n"
        "      if (__omsHasToJson(__omsArrayProto)) {\n"
        "        throw new __omsError('rpc result with custom toJSON is rejected to prevent unbounded serialization');\n"
        "      }\n"
        "      if (__omsIsSafeThenable(__omsArrayProto)) {\n"
        "        throw new __omsError('rpc result with callable then property is rejected to prevent lazy unbounded allocation');\n"
        "      }\n"
        "    }\n"
        "    if (producedArrayBuffer) {\n"
        "      if (__omsHasToJson(__omsArrayBufferProto)) {\n"
        "        throw new __omsError('rpc result with custom toJSON is rejected to prevent unbounded serialization');\n"
        "      }\n"
        "      if (__omsIsSafeThenable(__omsArrayBufferProto)) {\n"
        "        throw new __omsError('rpc result with callable then property is rejected to prevent lazy unbounded allocation');\n"
        "      }\n"
        "    }\n"
        "    return validated;\n"
        "  }\n"
        "  function __omsWrapFn(fn) {\n"
        "    if (__omsWeakSetHas.call(__omsWrappedFns, fn)) return fn;\n"
        "    const wrapped = function __omsBoundedRpc(...args) {\n"
        "      const out = __omsReflectApply(fn, this, args);\n"
        "      if (__omsIsSafeThenable(out)) {\n"
        "        return __omsBoundThenable(out, __OMS_MAX_RPC_BYTES);\n"
        "      }\n"
        "      return __omsBoundResult(out, __OMS_MAX_RPC_BYTES);\n"
        "    };\n"
        "    __omsWeakSetAdd.call(__omsWrappedFns, wrapped);\n"
        "    return wrapped;\n"
        "  }\n"
        "  function __omsWrapExports(target) {\n"
        "    if (!target || typeof target !== 'object') return target;\n"
        "    const copy = __omsObjectCreate(null);\n"
        "    const keys = __omsObjectKeys(target);\n"
        "    for (let idx = 0; idx < keys.length; idx++) {\n"
        "      const key = keys[idx];\n"
        "      if (key === 'hasOwnProperty') continue;\n"
        "      const desc = __omsGetOwnPropDesc(target, key);\n"
        "      if (desc !== undefined && ('get' in desc || 'set' in desc)) {\n"
        "        throw new __omsError('accessor properties on rpc.exports are forbidden');\n"
        "      }\n"
        "      const val = desc !== undefined ? desc.value : target[key];\n"
        "      copy[key] = typeof val === 'function' ? __omsWrapFn(val) : val;\n"
        "    }\n"
        "    if (__omsProxy !== null) {\n"
        "      return new __omsProxy(copy, {\n"
        "        get(obj, prop) {\n"
        "          if (prop === 'hasOwnProperty') {\n"
        "            return function(key) { return __omsHasOwn.call(obj, key); };\n"
        "          }\n"
        "          if (!__omsHasOwn.call(obj, prop)) return undefined;\n"
        "          return obj[prop];\n"
        "        },\n"
        "        set(obj, prop, val) {\n"
        "          if (prop === 'hasOwnProperty') {\n"
        "            throw new __omsError('overwriting hasOwnProperty on rpc.exports is forbidden');\n"
        "          }\n"
        "          obj[prop] = typeof val === 'function' ? __omsWrapFn(val) : val;\n"
        "          return true;\n"
        "        },\n"
        "        defineProperty(obj, prop, desc) {\n"
        "          if (prop === 'hasOwnProperty') {\n"
        "            throw new __omsError('overwriting hasOwnProperty on rpc.exports is forbidden');\n"
        "          }\n"
        "          if (desc && typeof desc === 'object') {\n"
        "            if ('get' in desc || 'set' in desc) {\n"
        "              throw new __omsError('accessor properties on rpc.exports are forbidden');\n"
        "            }\n"
        "            if ('value' in desc && typeof desc.value === 'function') {\n"
        "              const nextDesc = __omsObjectAssign(__omsObjectCreate(null), desc, { value: __omsWrapFn(desc.value) });\n"
        "              return __omsReflectDefineProperty(obj, prop, nextDesc);\n"
        "            }\n"
        "          }\n"
        "          return __omsReflectDefineProperty(obj, prop, desc);\n"
        "        },\n"
        "        setPrototypeOf() {\n"
        "          throw new __omsError('mutating rpc.exports prototype is forbidden');\n"
        "        },\n"
        "      });\n"
        "    }\n"
        "    __omsDefineProperty(copy, 'hasOwnProperty', {\n"
        "      enumerable: false,\n"
        "      configurable: false,\n"
        "      writable: false,\n"
        "      value(key) { return __omsHasOwn.call(copy, key); },\n"
        "    });\n"
        "    return copy;\n"
        "  }\n"
        "  if (typeof rpc !== 'undefined' && rpc && typeof rpc === 'object') {\n"
        "    let __omsCurrentExports = __omsWrapExports(rpc.exports || __omsObjectCreate(null));\n"
        "    const __omsDesc = __omsGetOwnPropDesc(rpc, 'exports');\n"
        "    if (!__omsDesc || __omsDesc.configurable !== false) {\n"
        "      __omsDefineProperty(rpc, 'exports', {\n"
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
