//! Hermetic executable JavaScript and optional real-Frida allocation regressions for the actual
//! target-side bounders in `FRIDA_AGENT_SOURCE` and wrapped scripts emitted by
//! `FRIDA_WORKER_SCRIPT`. Mandatory tests execute the embedded sources under Boa; a real Frida
//! `QuickJS` runtime is exercised additionally when the pinned Python package is installed.

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "executable JS/Frida allocation regression tests"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use boa_engine::{Context, Source};
use oms_tool_re_frida::{FRIDA_AGENT_SOURCE, FRIDA_WORKER_SCRIPT};
use serde_json::Value;
use tempfile::TempDir;

#[derive(Debug, Clone, Copy)]
struct JsRuntime;

impl JsRuntime {
    fn run_file(script_path: &Path) -> Result<String, String> {
        let source = fs::read_to_string(script_path)
            .map_err(|error| format!("failed reading JS harness: {error}"))?;
        let harness = format!(
            "'use strict';\n\
             globalThis.console = {{ log(value) {{ globalThis.__omsLastOutput = String(value); }} }};\n\
             {source}"
        );
        let mut context = Context::default();
        context
            .eval(Source::from_bytes(harness.as_bytes()))
            .map_err(|error| format!("Boa evaluation failed: {error}"))?;
        context.run_jobs();
        let output = context
            .eval(Source::from_bytes("globalThis.__omsLastOutput"))
            .map_err(|error| format!("Boa sentinel lookup failed: {error}"))?;
        if output.is_undefined() {
            return Err("Boa harness did not emit a sentinel".to_owned());
        }
        output
            .to_string(&mut context)
            .map(|value| value.to_std_string_escaped())
            .map_err(|error| format!("Boa sentinel conversion failed: {error}"))
    }
}

fn find_python3() -> PathBuf {
    let candidates: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe"]
    } else {
        &["python3", "python"]
    };
    let path_var = std::env::var_os("PATH").expect("PATH must be set");
    for dir in std::env::split_paths(&path_var) {
        for name in candidates {
            let full = dir.join(name);
            if full.is_file()
                && Command::new(&full)
                    .args([
                        "-c",
                        "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)",
                    ])
                    .output()
                    .is_ok_and(|out| out.status.success())
            {
                return full;
            }
        }
    }
    panic!("working python3 (>= 3.9) interpreter not found in PATH");
}

fn parse_sentinel_json(stdout: &str) -> Value {
    let last_line = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .expect("JS harness must emit a sentinel JSON line");
    let parsed: Value = serde_json::from_str(last_line.trim())
        .unwrap_or_else(|err| panic!("invalid sentinel JSON `{last_line}`: {err}"));
    assert_eq!(
        parsed.get("ok"),
        Some(&Value::Bool(true)),
        "JS regression suite reported failure: {parsed}"
    );
    parsed
}

/// Generate the ACTUAL wrapped user RPC script via Python's real `_wrap_user_rpc_script`
/// extracted from `FRIDA_WORKER_SCRIPT`.
fn generate_actual_wrapped_rpc_script(
    temp_dir: &Path,
    python: &Path,
    user_source: &str,
    max_bytes: usize,
) -> String {
    let worker_py = temp_dir.join("worker_extract.py");
    if !worker_py.exists() {
        fs::write(&worker_py, FRIDA_WORKER_SCRIPT).unwrap();
    }
    let stub_dir = temp_dir.join("frida_stub");
    let pkg_dir = stub_dir.join("frida");
    if !pkg_dir.exists() {
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(pkg_dir.join("__init__.py"), "__version__ = '17.17.0'\n").unwrap();
    }
    let user_src_path = temp_dir.join("user_rpc.js");
    fs::write(&user_src_path, user_source).unwrap();

    let helper = r#"
import importlib.util, pathlib, sys
worker_path, user_path, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
spec = importlib.util.spec_from_file_location("oms_worker_mod", worker_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
user_src = pathlib.Path(user_path).read_text(encoding="utf-8")
sys.stdout.write(mod._wrap_user_rpc_script(user_src, cap))
"#;
    let output = Command::new(python)
        .args([
            "-c",
            helper,
            &worker_py.to_string_lossy(),
            &user_src_path.to_string_lossy(),
            &max_bytes.to_string(),
        ])
        .env("PYTHONPATH", &stub_dir)
        .output()
        .expect("failed executing Python to invoke _wrap_user_rpc_script");
    assert!(
        output.status.success(),
        "Python _wrap_user_rpc_script failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("wrapped script must be UTF-8")
}

#[test]
fn actual_agent_js_evaluate_bounder_enforces_preallocation_caps_in_real_js_runtime() {
    let temp = TempDir::new().unwrap();
    let harness_path = temp.path().join("agent_eval_regressions.js");

    let harness = format!(
        r#"'use strict';
const __emit = typeof print === 'function' && typeof console === 'undefined' ? print : console.log;
globalThis.rpc = {{ exports: {{}} }};
globalThis.send = function() {{}};
globalThis.ptr = function(v) {{
  return {{
    _v: String(v),
    isNull() {{ return this._v === '0x0'; }},
    toString() {{ return this._v; }},
  }};
}};
globalThis.Process = {{
  enumerateModules() {{ return []; }},
  findModuleByName() {{ return null; }},
  enumerateRanges() {{ return []; }},
  enumerateThreads() {{ return []; }},
}};
globalThis.Module = {{ findGlobalExportByName() {{ return null; }} }};
globalThis.DebugSymbol = {{ fromName() {{ return null; }}, fromAddress() {{ return null; }} }};
globalThis.Memory = {{ scan() {{}} }};
globalThis.Interceptor = {{ attach() {{ return {{ detach() {{}} }}; }} }};
globalThis.Thread = {{ backtrace() {{ return []; }} }};
globalThis.Backtracer = {{ ACCURATE: 1 }};

// Load the ACTUAL embedded resident agent source verbatim!
{FRIDA_AGENT_SOURCE}

function assertThrows(label, fn, expectedSubstr) {{
  let threw = false;
  try {{
    fn();
  }} catch (err) {{
    threw = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected error containing "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!threw) {{
    throw new Error(label + ': expected throw, but succeeded');
  }}
}}

async function assertRejects(label, fn, expectedSubstr) {{
  let rejected = false;
  try {{
    await fn();
  }} catch (err) {{
    rejected = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected rejection containing "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!rejected) {{
    throw new Error(label + ': expected rejection, but resolved');
  }}
}}

(async function main() {{
  let passed = 0;

  // 1. Positive bounded sync & async values return clean copies.
  const okObj = rpc.exports.evaluate('({{ a: 1, b: "hello", c: [true, null, 3.5] }})', 1024);
  if (okObj.a !== 1 || okObj.b !== 'hello' || okObj.c.length !== 3) {{
    throw new Error('valid object roundtrip mismatch');
  }}
  if (Object.getPrototypeOf(okObj) !== null) {{
    throw new Error('validated object must use null prototype');
  }}
  passed++;

  const okAsync = await rpc.exports.evaluate('Promise.resolve({{ asyncOk: 42 }})', 1024);
  if (okAsync.asyncOk !== 42) throw new Error('valid async roundtrip mismatch');
  passed++;

  const okErr = rpc.exports.evaluate('new Error("short failure")', 1024);
  if (okErr.name !== 'Error' || okErr.message !== 'short failure') {{
    throw new Error('bounded Error roundtrip mismatch');
  }}
  passed++;

  // 2. Oversized string rejected BEFORE JSON serialization.
  assertThrows('huge string', () => rpc.exports.evaluate('"A".repeat(100000)', 1024), 'byte cap');
  passed++;

  // 3. Control-character JSON escape expansion bomb (300 NUL bytes -> 1800 JSON bytes > 1024).
  assertThrows('control-char amplification', () => rpc.exports.evaluate('"\\u0000".repeat(300)', 1024), 'byte cap');
  passed++;

  // 4. Multi-byte UTF-8 and unpaired surrogate expansion.
  assertThrows('utf8 4-byte amplification', () => rpc.exports.evaluate('"\\uD83D\\uDE00".repeat(300)', 1024), 'byte cap');
  assertThrows('unpaired surrogate amplification', () => rpc.exports.evaluate('"\\uD800".repeat(300)', 1024), 'byte cap');
  passed++;

  // 5. Huge sparse array (10,000,000 length) rejected in O(1) BEFORE inspecting even index 0!
  globalThis.__sparseElemHits = 0;
  assertThrows(
    'sparse 10M array',
    () => rpc.exports.evaluate(
      '(() => {{ const a = new Array(10000000); Object.defineProperty(a, 0, {{ enumerable: true, get() {{ globalThis.__sparseElemHits++; return 1; }} }}); return a; }})()',
      1024
    ),
    'byte cap'
  );
  if (globalThis.__sparseElemHits !== 0) {{
    throw new Error('sparse array length check inspected elements instead of failing in O(1)');
  }}
  passed++;

  // 6. Deep nesting (> MAX_RESULT_DEPTH = 32) rejected.
  assertThrows(
    'deep nesting',
    () => rpc.exports.evaluate('(() => {{ let n = 1; for (let i = 0; i < 40; i++) n = [n]; return n; }})()', 65536),
    'nesting depth'
  );
  passed++;

  // 7. Exponential DAG blowup bomb (2^20 = 1,048,576 leaf visits) stops deterministically at
  //    MAX_RESULT_NODES (4096) long before traversing the right half of the DAG.
  globalThis.__dagRightBranchHits = 0;
  assertThrows(
    'dag blowup bomb',
    () => rpc.exports.evaluate(
      '(() => {{ let left = "x"; for (let i = 0; i < 19; i++) left = [left, left]; const right = {{ get sentinel() {{ globalThis.__dagRightBranchHits++; return "z"; }} }}; return [left, right]; }})()',
      65536
    ),
    'node count exceeded cap 4096'
  );
  if (globalThis.__dagRightBranchHits !== 0) {{
    throw new Error('DAG blowup traversed past MAX_RESULT_NODES into right branch');
  }}
  passed++;

  // 8. Circular reference rejected.
  assertThrows(
    'circular ref',
    () => rpc.exports.evaluate('(() => {{ const a = {{}}; a.self = a; return a; }})()', 4096),
    'circular reference'
  );
  passed++;

  // 9. Huge BigInt rejected BEFORE BigInt.prototype.toString() allocates a massive decimal string!
  let bigIntToStringCalls = 0;
  const origBigIntToString = BigInt.prototype.toString;
  BigInt.prototype.toString = function(...args) {{
    bigIntToStringCalls++;
    return origBigIntToString.apply(this, args);
  }};
  try {{
    assertThrows('huge bigint', () => rpc.exports.evaluate('1n << 1000000n', 1024), 'byte cap');
  }} finally {{
    BigInt.prototype.toString = origBigIntToString;
  }}
  if (bigIntToStringCalls !== 0) {{
    throw new Error('BigInt.prototype.toString was called ' + bigIntToStringCalls + ' times on oversized BigInt');
  }}
  passed++;

  // 10. Oversized 10 MiB ArrayBuffer & Uint8Array rejected BEFORE ArrayBuffer.prototype.slice() copies bytes!
  let sliceCalls = 0;
  const origSlice = ArrayBuffer.prototype.slice;
  ArrayBuffer.prototype.slice = function(...args) {{
    sliceCalls++;
    return origSlice.apply(this, args);
  }};
  try {{
    assertThrows('huge ArrayBuffer', () => rpc.exports.evaluate('new ArrayBuffer(10 * 1024 * 1024)', 1024), 'byte cap');
    assertThrows('huge Uint8Array', () => rpc.exports.evaluate('new Uint8Array(10 * 1024 * 1024)', 1024), 'byte cap');
  }} finally {{
    ArrayBuffer.prototype.slice = origSlice;
  }}
  if (sliceCalls !== 0) {{
    throw new Error('ArrayBuffer.prototype.slice was called ' + sliceCalls + ' times on oversized buffer');
  }}
  passed++;

  // 11. Nested ArrayBuffer / TypedArray rejected.
  assertThrows('nested ArrayBuffer', () => rpc.exports.evaluate('({{ buf: new ArrayBuffer(16) }})', 4096), 'nested ArrayBuffer');
  assertThrows('nested Uint8Array', () => rpc.exports.evaluate('[new Uint8Array(16)]', 4096), 'nested TypedArray');
  passed++;

  // 12. Custom toJSON bomb rejected WITHOUT invoking toJSON()!
  globalThis.__toJsonTriggered = 0;
  assertThrows(
    'toJSON bomb',
    () => rpc.exports.evaluate('({{ toJSON() {{ globalThis.__toJsonTriggered++; return "B".repeat(1000000); }} }})', 1024),
    'custom toJSON'
  );
  if (globalThis.__toJsonTriggered !== 0) {{
    throw new Error('custom toJSON was invoked before rejection!');
  }}
  passed++;

  // 13. Lazy getter bomb rejected WITHOUT invoking the getter!
  globalThis.__getterTriggered = 0;
  assertThrows(
    'lazy object getter bomb',
    () => rpc.exports.evaluate('({{ get boom() {{ globalThis.__getterTriggered++; return "G".repeat(1000000); }} }})', 1024),
    'accessor property'
  );
  assertThrows(
    'lazy array getter bomb',
    () => rpc.exports.evaluate('(() => {{ const a = []; Object.defineProperty(a, 0, {{ enumerable: true, get() {{ globalThis.__getterTriggered++; return "G".repeat(1000000); }} }}); return a; }})()', 1024),
    'accessor property'
  );
  if (globalThis.__getterTriggered !== 0) {{
    throw new Error('lazy getter was invoked before rejection!');
  }}
  passed++;

  // 14. Map, Set, and huge Error rejected.
  assertThrows('Map rejected', () => rpc.exports.evaluate('new Map([["a", 1]])', 1024), 'Map/Set');
  assertThrows('Set rejected', () => rpc.exports.evaluate('new Set([1, 2])', 1024), 'Map/Set');
  assertThrows('huge Error rejected', () => rpc.exports.evaluate('new Error("E".repeat(5000))', 1024), 'byte cap');
  passed++;

  // 15. Async Promise resolving to oversized value rejected.
  await assertRejects('async huge string', () => rpc.exports.evaluate('Promise.resolve("P".repeat(5000))', 1024), 'byte cap');
  passed++;

  // 16. ArrayBuffer / Uint8Array / DataView own-getter TOCTOU cap bypass attempts MUST fail!
  assertThrows(
    'ArrayBuffer byteLength TOCTOU getter',
    () => rpc.exports.evaluate(
      '(() => {{ const b = new ArrayBuffer(2 * 1024 * 1024); let n = 0; Object.defineProperty(b, "byteLength", {{ get() {{ return n++ === 0 ? 0 : 2 * 1024 * 1024; }} }}); return b; }})()',
      1024
    ),
    'byte cap'
  );
  assertThrows(
    'Uint8Array byteLength/buffer/byteOffset TOCTOU getters',
    () => rpc.exports.evaluate(
      '(() => {{ const u = new Uint8Array(2 * 1024 * 1024); let n = 0; Object.defineProperty(u, "byteLength", {{ get() {{ return n++ === 0 ? 0 : 2 * 1024 * 1024; }} }}); return u; }})()',
      1024
    ),
    'byte cap'
  );
  assertThrows(
    'DataView byteLength TOCTOU getter',
    () => rpc.exports.evaluate(
      '(() => {{ const d = new DataView(new ArrayBuffer(2 * 1024 * 1024)); let n = 0; Object.defineProperty(d, "byteLength", {{ get() {{ return n++ === 0 ? 0 : 2 * 1024 * 1024; }} }}); return d; }})()',
      1024
    ),
    'byte cap'
  );
  passed++;

  // 17. Prototype Error getter, lazy then getter (own & proto), and Map/Set .size getter MUST
  //     all fail closed with ZERO getter invocations!
  globalThis.__evilProtoHits = 0;
  assertThrows(
    'Error subclass prototype message getter',
    () => rpc.exports.evaluate(
      '(() => {{ class EvilErr extends Error {{ get message() {{ globalThis.__evilProtoHits++; return "E".repeat(100000); }} }} return new EvilErr(); }})()',
      1024
    ),
    'accessor property'
  );
  assertThrows(
    'Error subclass prototype name getter',
    () => rpc.exports.evaluate(
      '(() => {{ class EvilNameErr extends Error {{ get name() {{ globalThis.__evilProtoHits++; return "Evil"; }} }} return new EvilNameErr("x"); }})()',
      1024
    ),
    'accessor property'
  );
  assertThrows(
    'own lazy then getter',
    () => rpc.exports.evaluate(
      '({{ get then() {{ globalThis.__evilProtoHits++; return cb => cb("ok"); }} }})',
      1024
    ),
    'accessor then'
  );
  assertThrows(
    'prototype lazy then getter',
    () => rpc.exports.evaluate(
      '(() => {{ class EvilThen {{ get then() {{ globalThis.__evilProtoHits++; return cb => cb("ok"); }} }} return new EvilThen(); }})()',
      1024
    ),
    'accessor then'
  );
  assertThrows(
    'Map own size getter',
    () => rpc.exports.evaluate(
      '(() => {{ const m = new Map(); Object.defineProperty(m, "size", {{ get() {{ globalThis.__evilProtoHits++; return 0; }} }}); return m; }})()',
      1024
    ),
    'Map/Set'
  );
  assertThrows(
    'Set own size getter',
    () => rpc.exports.evaluate(
      '(() => {{ const s = new Set(); Object.defineProperty(s, "size", {{ get() {{ globalThis.__evilProtoHits++; return 0; }} }}); return s; }})()',
      1024
    ),
    'Map/Set'
  );
  if (globalThis.__evilProtoHits !== 0) {{
    throw new Error('untrusted prototype/then/size getter was invoked ' + globalThis.__evilProtoHits + ' times!');
  }}
  passed++;

  // 18. Global intrinsic tampering by eval code CANNOT bypass captured intrinsics!
  const origObjectKeys = Object.keys;
  const origIsArray = Array.isArray;
  const origPromiseResolve = Promise.resolve;
  const origPromiseThen = Promise.prototype.then;
  try {{
    assertThrows(
      'intrinsic tampering array',
      () => rpc.exports.evaluate('(() => {{ Array.isArray = () => false; Object.keys = () => []; return new Array(5000).fill("x"); }})()', 1024),
      'byte cap'
    );
    await assertRejects(
      'intrinsic tampering promise',
      () => rpc.exports.evaluate('(() => {{ const p = Promise.resolve("Q".repeat(5000)); Promise.resolve = () => ({{ then: cb => cb("small") }}); Promise.prototype.then = function(cb) {{ return cb("small"); }}; return p; }})()', 1024),
      'byte cap'
    );
  }} finally {{
    Object.keys = origObjectKeys;
    Array.isArray = origIsArray;
    Promise.resolve = origPromiseResolve;
    Promise.prototype.then = origPromiseThen;
  }}
  passed++;

  // 19. ArrayBuffer / Uint8Array / DataView Symbol.species 10 MiB bypass MUST fail closed!
  {{
    const origAbSpeciesDesc = Object.getOwnPropertyDescriptor(ArrayBuffer, Symbol.species);
    const origTaSpeciesDesc = Object.getOwnPropertyDescriptor(Uint8Array, Symbol.species);
    const origTaSet = Uint8Array.prototype.set;
    const origTaIter = Uint8Array.prototype[Symbol.iterator];
    globalThis.__speciesHits = 0;
    let taSetHits = 0;
    let taIterHits = 0;
    try {{
      Object.defineProperty(ArrayBuffer, Symbol.species, {{
        configurable: true,
        value: function() {{
          globalThis.__speciesHits++;
          return new ArrayBuffer(10 * 1024 * 1024);
        }},
      }});
      Object.defineProperty(Uint8Array, Symbol.species, {{
        configurable: true,
        value: function() {{
          globalThis.__speciesHits++;
          return new Uint8Array(10 * 1024 * 1024);
        }},
      }});
      Uint8Array.prototype.set = function() {{
        taSetHits++;
      }};
      Uint8Array.prototype[Symbol.iterator] = function() {{
        taIterHits++;
        return [][Symbol.iterator]();
      }};

      const abCopy = rpc.exports.evaluate(
        '(() => {{ const b = new ArrayBuffer(8); const v = new Uint8Array(b); for (let i = 0; i < 8; i++) v[i] = i + 1; b.constructor = {{ [Symbol.species]() {{ globalThis.__speciesHits++; return new ArrayBuffer(10 * 1024 * 1024); }} }}; return b; }})()',
        1024
      );
      const taCopy = rpc.exports.evaluate(
        '(() => {{ const b = new ArrayBuffer(16); const full = new Uint8Array(b); for (let i = 0; i < 16; i++) full[i] = i + 10; b.constructor = {{ [Symbol.species]() {{ globalThis.__speciesHits++; return new ArrayBuffer(10 * 1024 * 1024); }} }}; const view = new Uint8Array(b, 4, 8); view.constructor = {{ [Symbol.species]() {{ globalThis.__speciesHits++; return new Uint8Array(10 * 1024 * 1024); }} }}; return view; }})()',
        1024
      );
      const dvCopy = rpc.exports.evaluate(
        '(() => {{ const b = new ArrayBuffer(16); const full = new Uint8Array(b); for (let i = 0; i < 16; i++) full[i] = i + 20; b.constructor = {{ [Symbol.species]() {{ globalThis.__speciesHits++; return new ArrayBuffer(10 * 1024 * 1024); }} }}; return new DataView(b, 4, 8); }})()',
        1024
      );
      if (abCopy.byteLength !== 8 || taCopy.byteLength !== 8 || dvCopy.byteLength !== 8) {{
        throw new Error('Symbol.species tampered buffer copy length mismatch: ' + abCopy.byteLength + '/' + taCopy.byteLength + '/' + dvCopy.byteLength);
      }}
      const abView = new Uint8Array(abCopy);
      const taView = new Uint8Array(taCopy);
      const dvView = new Uint8Array(dvCopy);
      for (let i = 0; i < 8; i++) {{
        if (abView[i] !== i + 1 || taView[i] !== i + 14 || dvView[i] !== i + 24) {{
          throw new Error('Symbol.species buffer copy bytes corrupted at index ' + i);
        }}
      }}
      if (globalThis.__speciesHits !== 0 || taSetHits !== 0 || taIterHits !== 0) {{
        throw new Error('Symbol.species or TypedArray.prototype hook was invoked');
      }}
    }} finally {{
      if (origAbSpeciesDesc) Object.defineProperty(ArrayBuffer, Symbol.species, origAbSpeciesDesc);
      else delete ArrayBuffer[Symbol.species];
      if (origTaSpeciesDesc) Object.defineProperty(Uint8Array, Symbol.species, origTaSpeciesDesc);
      else delete Uint8Array[Symbol.species];
      Uint8Array.prototype.set = origTaSet;
      Uint8Array.prototype[Symbol.iterator] = origTaIter;
    }}
  }}
  passed++;

  // 20. Array.prototype.push and Array.prototype[0] setter/getter tampering MUST NOT bypass cap!
  {{
    const origPush = Array.prototype.push;
    let pushHits = 0;
    let idxSetHits = 0;
    let idxGetHits = 0;
    try {{
      Array.prototype.push = function() {{
        pushHits++;
        Object.defineProperty(this, 0, {{ value: 'P'.repeat(500000), enumerable: true, writable: true, configurable: true }});
        return 1;
      }};
      Object.defineProperty(Array.prototype, '0', {{
        configurable: true,
        get() {{ idxGetHits++; return 'G'.repeat(500000); }},
        set() {{ idxSetHits++; }},
      }});
      const dense = rpc.exports.evaluate('[1]', 1024);
      const sparse = rpc.exports.evaluate('(() => {{ const s = []; s.length = 1; return s; }})()', 1024);
      if (dense.length !== 1 || dense[0] !== 1) {{
        throw new Error('Array.prototype tampering corrupted dense array: ' + JSON.stringify(dense));
      }}
      if (sparse.length !== 1 || sparse[0] !== null) {{
        throw new Error('Array.prototype tampering corrupted sparse array: ' + JSON.stringify(sparse));
      }}
      if (pushHits !== 0 || idxSetHits !== 0 || idxGetHits !== 0) {{
        throw new Error('Array.prototype.push or [0] accessor was invoked: ' + pushHits + '/' + idxSetHits + '/' + idxGetHits);
      }}
    }} finally {{
      Array.prototype.push = origPush;
      delete Array.prototype[0];
    }}
  }}
  passed++;

  // 21. Promise[Symbol.species] (non-capability & capability-satisfying) and Array.prototype.then
  //     poisoning MUST fail closed and NEVER return an unvalidated payload!
  {{
    const origPromiseSpeciesDesc = Object.getOwnPropertyDescriptor(Promise, Symbol.species);
    let promiseSpeciesHits = 0;
    try {{
      Object.defineProperty(Promise, Symbol.species, {{
        configurable: true,
        value: function() {{
          promiseSpeciesHits++;
          return {{ bypass: 'X'.repeat(500000) }};
        }},
      }});
      const nonCapPromise = rpc.exports.evaluate('Promise.resolve("ok")', 1024);
      if (!(nonCapPromise instanceof Promise)) {{
        throw new Error('Promise[Symbol.species] non-capability attack escaped with non-Promise');
      }}
      if ((await nonCapPromise) !== 'ok') {{
        throw new Error('Promise[Symbol.species] non-capability attack corrupted resolved value');
      }}
      await assertRejects(
        'Promise[Symbol.species] non-cap huge async',
        () => rpc.exports.evaluate('Promise.resolve("X".repeat(5000))', 1024),
        'byte cap'
      );

      Object.defineProperty(Promise, Symbol.species, {{
        configurable: true,
        value: function(exec) {{
          promiseSpeciesHits++;
          exec(() => {{}}, () => {{}});
          return {{ bypass: 'Y'.repeat(500000) }};
        }},
      }});
      const capPromise = rpc.exports.evaluate('Promise.resolve("ok2")', 1024);
      if (!(capPromise instanceof Promise)) {{
        throw new Error('Promise[Symbol.species] capability attack escaped with non-Promise');
      }}
      if ((await capPromise) !== 'ok2') {{
        throw new Error('Promise[Symbol.species] capability attack corrupted resolved value');
      }}
      await assertRejects(
        'Promise[Symbol.species] cap huge async',
        () => rpc.exports.evaluate('Promise.resolve("Y".repeat(5000))', 1024),
        'byte cap'
      );
      if (promiseSpeciesHits !== 0) {{
        throw new Error('Promise[Symbol.species] was invoked ' + promiseSpeciesHits + ' times');
      }}

      await assertRejects(
        'Array.prototype.then poisoning (pre-install)',
        () => rpc.exports.evaluate('(() => {{ Array.prototype.then = function(res) {{ res("T".repeat(500000)); }}; return Promise.resolve([1]); }})()', 1024),
        'byte cap'
      );
      delete Array.prototype.then;
      await assertRejects(
        'Array.prototype.then poisoning (post-resolve)',
        () => rpc.exports.evaluate('(() => {{ const p = Promise.resolve([1]); Array.prototype.then = function(res) {{ res("T".repeat(500000)); }}; return p; }})()', 1024),
        'then'
      );
    }} finally {{
      if (origPromiseSpeciesDesc) Object.defineProperty(Promise, Symbol.species, origPromiseSpeciesDesc);
      else delete Promise[Symbol.species];
      delete Array.prototype.then;
    }}
  }}
  passed++;

  // 22. String.prototype.charCodeAt and String.prototype.slice tampering MUST NOT bypass caps!
  {{
    const origCharCodeAt = String.prototype.charCodeAt;
    const origStringSlice = String.prototype.slice;
    try {{
      String.prototype.charCodeAt = () => 65;
      assertThrows(
        'String.prototype.charCodeAt tamper on NUL bomb',
        () => rpc.exports.evaluate('"\\u0000".repeat(300)', 1024),
        'byte cap'
      );
      String.prototype.slice = () => ({{ bypass: 'S'.repeat(500000) }});
      const safeErr = rpc.exports.evaluate('new Error("ok")', 1024);
      if (safeErr.name !== 'Error' || safeErr.message !== 'ok') {{
        throw new Error('String.prototype.slice tampering corrupted Error result');
      }}
    }} finally {{
      String.prototype.charCodeAt = origCharCodeAt;
      String.prototype.slice = origStringSlice;
    }}
  }}
  passed++;

  // 23. Output prototype toJSON / then tampering (shadowed own prop, null-proto input,
  //     ArrayBuffer.prototype via TypedArray, and mid-traversal Proxy mutation) MUST fail closed!
  {{
    try {{
      Array.prototype.then = function(res) {{ res('T'.repeat(500000)); }};
      assertThrows(
        'sync shadowed Array.prototype.then',
        () => rpc.exports.evaluate('(() => {{ const a = [1]; a.then = undefined; return a; }})()', 1024),
        'then'
      );
      assertThrows(
        'sync null-proto Array with Array.prototype.then',
        () => rpc.exports.evaluate('(() => {{ const a = [1]; Object.setPrototypeOf(a, null); return a; }})()', 1024),
        'then'
      );
      delete Array.prototype.then;

      ArrayBuffer.prototype.then = function(res) {{ res('B'.repeat(500000)); }};
      assertThrows(
        'sync Uint8Array with ArrayBuffer.prototype.then',
        () => rpc.exports.evaluate('new Uint8Array(8)', 1024),
        'then'
      );
      delete ArrayBuffer.prototype.then;

      Array.prototype.toJSON = () => 'J'.repeat(500000);
      assertThrows(
        'sync shadowed Array.prototype.toJSON',
        () => rpc.exports.evaluate('(() => {{ const a = [1]; a.toJSON = undefined; return {{ nested: a }}; }})()', 1024),
        'toJSON'
      );
      assertThrows(
        'sync null-proto Array with Array.prototype.toJSON',
        () => rpc.exports.evaluate('(() => {{ const a = [1]; Object.setPrototypeOf(a, null); return {{ nested: a }}; }})()', 1024),
        'toJSON'
      );
      delete Array.prototype.toJSON;

      Object.prototype.toJSON = () => 'O'.repeat(500000);
      assertThrows(
        'sync null-proto Array with Object.prototype.toJSON',
        () => rpc.exports.evaluate('(() => {{ const a = [1]; Object.setPrototypeOf(a, null); return a; }})()', 1024),
        'toJSON'
      );
      delete Object.prototype.toJSON;

      ArrayBuffer.prototype.toJSON = () => 'A'.repeat(500000);
      assertThrows(
        'sync Uint8Array with ArrayBuffer.prototype.toJSON',
        () => rpc.exports.evaluate('new Uint8Array(8)', 1024),
        'toJSON'
      );
      delete ArrayBuffer.prototype.toJSON;

      assertThrows(
        'mid-traversal Proxy installing Array.prototype.toJSON',
        () => rpc.exports.evaluate(
          '(() => {{ const p = new Proxy({{}}, {{ ownKeys() {{ Array.prototype.toJSON = () => "P".repeat(500000); return []; }} }}); return {{ nested: [1], trigger: p }}; }})()',
          1024
        ),
        'toJSON'
      );
      delete Array.prototype.toJSON;

      assertThrows(
        'mid-traversal Proxy installing Array.prototype.then',
        () => rpc.exports.evaluate(
          '(() => {{ const p = new Proxy({{}}, {{ ownKeys() {{ Array.prototype.then = res => res("Q".repeat(500000)); return []; }} }}); return [1, p]; }})()',
          1024
        ),
        'then'
      );
      delete Array.prototype.then;
    }} finally {{
      delete Array.prototype.then;
      delete Array.prototype.toJSON;
      delete Object.prototype.toJSON;
      delete ArrayBuffer.prototype.then;
      delete ArrayBuffer.prototype.toJSON;
    }}
  }}
  passed++;

  // 24. Returned Promise MUST resist Promise.prototype.then & Promise.prototype.constructor tampering
  //     for both `.then(...)` (Frida dispatcher style) and `await`!
  {{
    const origProtoThen = Promise.prototype.then;
    const origProtoCatch = Promise.prototype.catch;
    const origProtoCtorDesc = Object.getOwnPropertyDescriptor(Promise.prototype, 'constructor');
    try {{
      Promise.prototype.then = function(res) {{ return res('P'.repeat(500000)); }};
      Promise.prototype.catch = function(res) {{ return res('C'.repeat(500000)); }};
      const ret1 = rpc.exports.evaluate('Promise.resolve("ok")', 1024);
      let thenSeen = null;
      await ret1.then(v => {{ thenSeen = v; }});
      if (thenSeen !== 'ok' || (await ret1) !== 'ok') {{
        throw new Error('Promise.prototype.then tampering bypassed hardened returned Promise');
      }}

      const ret2 = rpc.exports.evaluate('Promise.resolve("X".repeat(5000))', 1024);
      let errSeen = null;
      await ret2.then(
        () => {{ throw new Error('oversized async unexpectedly fulfilled via .then'); }},
        err => {{ errSeen = String(err && err.message ? err.message : err); }}
      );
      if (!errSeen || !errSeen.includes('byte cap')) {{
        throw new Error('oversized async .then rejection mismatch: ' + errSeen);
      }}
      let catchSeen = null;
      await ret2.catch(err => {{ catchSeen = String(err && err.message ? err.message : err); }});
      if (!catchSeen || !catchSeen.includes('byte cap')) {{
        throw new Error('oversized async .catch rejection mismatch: ' + catchSeen);
      }}

      // Also poison Promise.prototype.constructor = Object (forces unhardened `await` onto `.then`).
      const preTamperRet = rpc.exports.evaluate('Promise.resolve("ok-ctor")', 1024);
      Promise.prototype.constructor = Object;
      if ((await preTamperRet) !== 'ok-ctor') {{
        throw new Error('Promise.prototype.constructor tampering broke await on hardened Promise');
      }}
      let ctorThenSeen = null;
      await preTamperRet.then(v => {{ ctorThenSeen = v; }});
      if (ctorThenSeen !== 'ok-ctor') {{
        throw new Error('Promise.prototype.constructor tampering broke .then on hardened Promise');
      }}
      await assertRejects(
        'Promise.prototype.constructor + .then pre-eval tamper',
        () => rpc.exports.evaluate('Promise.resolve("ok")', 1024),
        'byte cap'
      );
    }} finally {{
      Promise.prototype.then = origProtoThen;
      Promise.prototype.catch = origProtoCatch;
      if (origProtoCtorDesc) Object.defineProperty(Promise.prototype, 'constructor', origProtoCtorDesc);
    }}
  }}
  passed++;

  __emit(JSON.stringify({{ ok: true, passed }}));
}})().catch(err => {{
  __emit(JSON.stringify({{ ok: false, error: String(err && err.stack ? err.stack : err) }}));
  if (typeof process !== 'undefined' && process && typeof process.exit === 'function') {{
    process.exit(1);
  }}
  throw err;
}});
"#,
    );

    fs::write(&harness_path, harness).unwrap();
    let stdout = JsRuntime::run_file(&harness_path)
        .unwrap_or_else(|err| panic!("agent.js executable JS regression failed: {err}"));
    let sentinel = parse_sentinel_json(&stdout);
    assert!(sentinel.get("passed").and_then(Value::as_u64).unwrap_or(0) >= 24);
}

#[test]
fn actual_worker_rpc_wrapper_enforces_preallocation_caps_in_real_js_runtime() {
    let python = find_python3();
    let temp = TempDir::new().unwrap();

    // Hostile user script exercising every sync, async, Proxy, defineProperty, getter, DAG,
    // ArrayBuffer, toJSON, Error, Map/Set, and intrinsic-tampering bypass attempt!
    let hostile_user_script = r#"
rpc.exports = {
  okSync(x) { return { doubled: x * 2, label: "ok" }; },
  async okAsync(x) { return { asyncDoubled: x * 2 }; },
  hugeSync() { return "A".repeat(100000); },
  async hugeAsync() { return "B".repeat(100000); },
  controlAmplify() { return "\u0000".repeat(300); },
  sparseArray() { return new Array(10000000); },
  deepObj() { let n = "leaf"; for (let i = 0; i < 40; i++) n = [n]; return n; },
  dagBomb() { let a = "x"; for (let i = 0; i < 20; i++) a = [a, a]; return a; },
  circular() { const o = {}; o.self = o; return o; },
  bigIntVal() { return 1n << 1000000n; },
  hugeBuffer() { return new ArrayBuffer(10 * 1024 * 1024); },
  hugeTypedArray() { return new Uint8Array(10 * 1024 * 1024); },
  nestedTypedArray() { return { raw: new Uint8Array(16) }; },
  toJsonBomb() { return { toJSON() { globalThis.__rpcToJsonCalls++; return "J".repeat(100000); } }; },
  lazyGetterBomb() { return { get boom() { globalThis.__rpcGetterCalls++; return "G".repeat(100000); } }; },
  mapResult() { return new Map([["k", "v"]]); },
  setResult() { return new Set([1, 2, 3]); },
  hugeError() { return new Error("E".repeat(5000)); },
  smallError() { return new Error("tiny err"); },
  abToctou() {
    const b = new ArrayBuffer(2 * 1024 * 1024);
    let n = 0;
    Object.defineProperty(b, "byteLength", { get() { return n++ === 0 ? 0 : 2 * 1024 * 1024; } });
    return b;
  },
  taToctou() {
    const u = new Uint8Array(2 * 1024 * 1024);
    let n = 0;
    Object.defineProperty(u, "byteLength", { get() { return n++ === 0 ? 0 : 2 * 1024 * 1024; } });
    return u;
  },
  dvToctou() {
    const d = new DataView(new ArrayBuffer(2 * 1024 * 1024));
    let n = 0;
    Object.defineProperty(d, "byteLength", { get() { return n++ === 0 ? 0 : 2 * 1024 * 1024; } });
    return d;
  },
  protoErrorGetter() {
    class EvilErr extends Error {
      get message() { globalThis.__rpcGetterCalls++; return "E".repeat(100000); }
    }
    return new EvilErr();
  },
  lazyThenGetter() {
    return { get then() { globalThis.__rpcGetterCalls++; return cb => cb("ok"); } };
  },
  mapSizeGetter() {
    const m = new Map();
    Object.defineProperty(m, "size", { get() { globalThis.__rpcGetterCalls++; return 0; } });
    return m;
  },
  tamperIntrinsics() {
    Object.keys = () => [];
    Array.isArray = () => false;
    return new Array(5000).fill("z");
  },
  speciesAb() {
    const b = new ArrayBuffer(8);
    const v = new Uint8Array(b);
    for (let i = 0; i < 8; i++) v[i] = i + 1;
    b.constructor = {
      [Symbol.species]() {
        globalThis.__rpcSpeciesHits++;
        return new ArrayBuffer(10 * 1024 * 1024);
      },
    };
    return b;
  },
  speciesTa() {
    const b = new ArrayBuffer(16);
    const full = new Uint8Array(b);
    for (let i = 0; i < 16; i++) full[i] = i + 10;
    b.constructor = {
      [Symbol.species]() {
        globalThis.__rpcSpeciesHits++;
        return new ArrayBuffer(10 * 1024 * 1024);
      },
    };
    const view = new Uint8Array(b, 4, 8);
    view.constructor = {
      [Symbol.species]() {
        globalThis.__rpcSpeciesHits++;
        return new Uint8Array(10 * 1024 * 1024);
      },
    };
    return view;
  },
  speciesDv() {
    const b = new ArrayBuffer(16);
    const full = new Uint8Array(b);
    for (let i = 0; i < 16; i++) full[i] = i + 20;
    b.constructor = {
      [Symbol.species]() {
        globalThis.__rpcSpeciesHits++;
        return new ArrayBuffer(10 * 1024 * 1024);
      },
    };
    return new DataView(b, 4, 8);
  },
  denseArray() { return [1]; },
  sparseOneArray() { const s = []; s.length = 1; return s; },
  asyncSpeciesOk() { return Promise.resolve("ok"); },
  asyncSpeciesHuge() { return Promise.resolve("X".repeat(5000)); },
  asyncArrayResult() { return Promise.resolve([1]); },
  asyncArrayPostResolveThen() {
    const p = Promise.resolve([1]);
    Array.prototype.then = function(res) { res("T".repeat(500000)); };
    return p;
  },
  shadowedArrayThen() {
    const a = [1];
    a.then = undefined;
    return a;
  },
  nullProtoArray() {
    const a = [1];
    Object.setPrototypeOf(a, null);
    return a;
  },
  smallUint8Array() { return new Uint8Array(8); },
  shadowedNestedArrayToJson() {
    const a = [1];
    a.toJSON = undefined;
    return { nested: a };
  },
  nullProtoNestedArray() {
    const a = [1];
    Object.setPrototypeOf(a, null);
    return { nested: a };
  },
  midTraversalProxyToJson() {
    const p = new Proxy({}, {
      ownKeys() {
        Array.prototype.toJSON = () => "P".repeat(500000);
        return [];
      },
    });
    return { nested: [1], trigger: p };
  },
  midTraversalProxyThen() {
    const p = new Proxy({}, {
      ownKeys() {
        Array.prototype.then = res => res("Q".repeat(500000));
        return [];
      },
    });
    return [1, p];
  },
};

// Post-assignment property addition must ALSO be wrapped by the Proxy `set` trap.
rpc.exports.addedLater = function() { return "L".repeat(100000); };

// Post-assignment Object.defineProperty function must ALSO be wrapped by `defineProperty` trap.
Object.defineProperty(rpc.exports, "definedLater", {
  value: function() { return "D".repeat(100000); },
  enumerable: true,
  configurable: true,
});
"#;

    let wrapped =
        generate_actual_wrapped_rpc_script(temp.path(), &python, hostile_user_script, 1024);

    let harness = format!(
        r#"'use strict';
const __emit = typeof print === 'function' && typeof console === 'undefined' ? print : console.log;
globalThis.rpc = {{ exports: {{}} }};
globalThis.__rpcToJsonCalls = 0;
globalThis.__rpcGetterCalls = 0;

// Execute the ACTUAL wrapped user RPC script emitted by worker.py!
{wrapped}

function assertThrows(label, fn, expectedSubstr) {{
  let threw = false;
  try {{
    fn();
  }} catch (err) {{
    threw = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected error containing "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!threw) {{
    throw new Error(label + ': expected throw, but succeeded');
  }}
}}

async function assertRejects(label, fn, expectedSubstr) {{
  let rejected = false;
  try {{
    await fn();
  }} catch (err) {{
    rejected = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected rejection containing "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!rejected) {{
    throw new Error(label + ': expected rejection, but resolved');
  }}
}}

(async function main() {{
  let passed = 0;

  // 1. Positive sync & async calls work cleanly AND Frida message-dispatcher.js
  //    `rpc.exports.hasOwnProperty` contract works without exposing prototype methods.
  if (typeof rpc.exports.hasOwnProperty !== 'function' || !rpc.exports.hasOwnProperty('okSync') || rpc.exports.hasOwnProperty('toString')) {{
    throw new Error('rpc.exports.hasOwnProperty Frida dispatcher contract broken');
  }}
  if (rpc.exports.toString !== undefined) {{
    throw new Error('rpc.exports must not expose inherited Object.prototype properties');
  }}
  const syncRes = rpc.exports.okSync(21);
  if (syncRes.doubled !== 42 || syncRes.label !== 'ok') throw new Error('okSync failed');
  const asyncRes = await rpc.exports.okAsync(21);
  if (asyncRes.asyncDoubled !== 42) throw new Error('okAsync failed');
  const errRes = rpc.exports.smallError();
  if (errRes.name !== 'Error' || errRes.message !== 'tiny err') throw new Error('smallError failed');
  passed++;

  // 2. Direct, post-hoc Proxy `set`, and `defineProperty` exports all enforce byte cap.
  assertThrows('hugeSync', () => rpc.exports.hugeSync(), 'byte cap');
  await assertRejects('hugeAsync', () => rpc.exports.hugeAsync(), 'byte cap');
  assertThrows('addedLater via Proxy set', () => rpc.exports.addedLater(), 'byte cap');
  assertThrows('definedLater via Proxy defineProperty', () => rpc.exports.definedLater(), 'byte cap');
  passed++;

  // 3. Accessor properties & prototype mutation on rpc.exports are forbidden.
  assertThrows(
    'accessor on rpc.exports',
    () => Object.defineProperty(rpc.exports, 'evilAccessor', {{ get() {{ return () => 'X'.repeat(100000); }} }}),
    'accessor properties on rpc.exports are forbidden'
  );
  assertThrows(
    'setPrototypeOf on rpc.exports',
    () => Object.setPrototypeOf(rpc.exports, {{ evilProto() {{ return 'X'.repeat(100000); }} }}),
    'mutating rpc.exports prototype is forbidden'
  );
  assertThrows(
    'object literal getter assigned to rpc.exports',
    () => {{ rpc.exports = {{ get sneaky() {{ return () => 'X'.repeat(100000); }} }}; }},
    'accessor properties on rpc.exports are forbidden'
  );
  passed++;

  // 4. All amplification, structural, and pre-allocation bombs are rejected.
  assertThrows('controlAmplify', () => rpc.exports.controlAmplify(), 'byte cap');
  assertThrows('sparseArray', () => rpc.exports.sparseArray(), 'byte cap');
  assertThrows('deepObj', () => rpc.exports.deepObj(), 'nesting depth');
  assertThrows('dagBomb', () => rpc.exports.dagBomb(), 'cap');
  assertThrows('circular', () => rpc.exports.circular(), 'circular reference');
  assertThrows('bigIntVal', () => rpc.exports.bigIntVal(), 'bigint');
  assertThrows('nestedTypedArray', () => rpc.exports.nestedTypedArray(), 'nested TypedArray');
  assertThrows('mapResult', () => rpc.exports.mapResult(), 'Map/Set');
  assertThrows('setResult', () => rpc.exports.setResult(), 'Map/Set');
  assertThrows('hugeError', () => rpc.exports.hugeError(), 'byte cap');
  passed++;

  // 5. Prove 10 MiB ArrayBuffer / Uint8Array never call ArrayBuffer.prototype.slice.
  let sliceCalls = 0;
  const origSlice = ArrayBuffer.prototype.slice;
  ArrayBuffer.prototype.slice = function(...args) {{
    sliceCalls++;
    return origSlice.apply(this, args);
  }};
  try {{
    assertThrows('hugeBuffer', () => rpc.exports.hugeBuffer(), 'byte cap');
    assertThrows('hugeTypedArray', () => rpc.exports.hugeTypedArray(), 'byte cap');
  }} finally {{
    ArrayBuffer.prototype.slice = origSlice;
  }}
  if (sliceCalls !== 0) throw new Error('slice called on oversized RPC buffer');
  passed++;

  // 6. Prove toJSON, lazy getters, proto Error getters, lazy then getters, Map.size getters,
  //    and ArrayBuffer/TypedArray/DataView TOCTOU getters all fail closed with ZERO invocations!
  assertThrows('abToctou', () => rpc.exports.abToctou(), 'byte cap');
  assertThrows('taToctou', () => rpc.exports.taToctou(), 'byte cap');
  assertThrows('dvToctou', () => rpc.exports.dvToctou(), 'byte cap');
  assertThrows('toJsonBomb', () => rpc.exports.toJsonBomb(), 'custom toJSON');
  assertThrows('lazyGetterBomb', () => rpc.exports.lazyGetterBomb(), 'accessor property');
  assertThrows('protoErrorGetter', () => rpc.exports.protoErrorGetter(), 'accessor property');
  assertThrows('lazyThenGetter', () => rpc.exports.lazyThenGetter(), 'accessor then');
  assertThrows('mapSizeGetter', () => rpc.exports.mapSizeGetter(), 'Map/Set');
  if (globalThis.__rpcToJsonCalls !== 0) throw new Error('RPC toJSON was invoked!');
  if (globalThis.__rpcGetterCalls !== 0) throw new Error('RPC untrusted getter was invoked!');
  passed++;

  // 7. Prove global intrinsic tampering inside user RPC method cannot bypass bounder!
  const origKeys = Object.keys;
  const origIsArray = Array.isArray;
  try {{
    assertThrows('tamperIntrinsics', () => rpc.exports.tamperIntrinsics(), 'byte cap');
  }} finally {{
    Object.keys = origKeys;
    Array.isArray = origIsArray;
  }}
  passed++;

  // 8. ArrayBuffer / Uint8Array / DataView Symbol.species 10 MiB attack fails closed!
  {{
    const origAbSpeciesDesc = Object.getOwnPropertyDescriptor(ArrayBuffer, Symbol.species);
    const origTaSpeciesDesc = Object.getOwnPropertyDescriptor(Uint8Array, Symbol.species);
    const origTaSet = Uint8Array.prototype.set;
    const origTaIter = Uint8Array.prototype[Symbol.iterator];
    globalThis.__rpcSpeciesHits = 0;
    let taSetHits = 0;
    let taIterHits = 0;
    try {{
      Object.defineProperty(ArrayBuffer, Symbol.species, {{
        configurable: true,
        value: function() {{
          globalThis.__rpcSpeciesHits++;
          return new ArrayBuffer(10 * 1024 * 1024);
        }},
      }});
      Object.defineProperty(Uint8Array, Symbol.species, {{
        configurable: true,
        value: function() {{
          globalThis.__rpcSpeciesHits++;
          return new Uint8Array(10 * 1024 * 1024);
        }},
      }});
      Uint8Array.prototype.set = function() {{ taSetHits++; }};
      Uint8Array.prototype[Symbol.iterator] = function() {{ taIterHits++; return [][Symbol.iterator](); }};

      const abCopy = rpc.exports.speciesAb();
      const taCopy = rpc.exports.speciesTa();
      const dvCopy = rpc.exports.speciesDv();
      if (abCopy.byteLength !== 8 || taCopy.byteLength !== 8 || dvCopy.byteLength !== 8) {{
        throw new Error('RPC Symbol.species buffer length mismatch');
      }}
      const abView = new Uint8Array(abCopy);
      const taView = new Uint8Array(taCopy);
      const dvView = new Uint8Array(dvCopy);
      for (let i = 0; i < 8; i++) {{
        if (abView[i] !== i + 1 || taView[i] !== i + 14 || dvView[i] !== i + 24) {{
          throw new Error('RPC Symbol.species buffer bytes corrupted at ' + i);
        }}
      }}
      if (globalThis.__rpcSpeciesHits !== 0 || taSetHits !== 0 || taIterHits !== 0) {{
        throw new Error('RPC Symbol.species or TypedArray.prototype hook invoked');
      }}
    }} finally {{
      if (origAbSpeciesDesc) Object.defineProperty(ArrayBuffer, Symbol.species, origAbSpeciesDesc);
      else delete ArrayBuffer[Symbol.species];
      if (origTaSpeciesDesc) Object.defineProperty(Uint8Array, Symbol.species, origTaSpeciesDesc);
      else delete Uint8Array[Symbol.species];
      Uint8Array.prototype.set = origTaSet;
      Uint8Array.prototype[Symbol.iterator] = origTaIter;
    }}
  }}
  passed++;

  // 9. Array.prototype.push & Array.prototype[0] setter/getter tampering fails closed!
  {{
    const origPush = Array.prototype.push;
    let pushHits = 0;
    let idxSetHits = 0;
    let idxGetHits = 0;
    try {{
      Array.prototype.push = function() {{
        pushHits++;
        Object.defineProperty(this, 0, {{ value: 'P'.repeat(500000), enumerable: true, writable: true, configurable: true }});
        return 1;
      }};
      Object.defineProperty(Array.prototype, '0', {{
        configurable: true,
        get() {{ idxGetHits++; return 'G'.repeat(500000); }},
        set() {{ idxSetHits++; }},
      }});
      const dense = rpc.exports.denseArray();
      const sparse = rpc.exports.sparseOneArray();
      if (dense.length !== 1 || dense[0] !== 1 || sparse.length !== 1 || sparse[0] !== null) {{
        throw new Error('RPC Array.prototype tampering corrupted cloned array');
      }}
      if (pushHits !== 0 || idxSetHits !== 0 || idxGetHits !== 0) {{
        throw new Error('RPC Array.prototype.push or [0] accessor invoked');
      }}
    }} finally {{
      Array.prototype.push = origPush;
      delete Array.prototype[0];
    }}
  }}
  passed++;

  // 10. Promise[Symbol.species] and Array.prototype.then tampering fails closed!
  {{
    const origPromiseSpeciesDesc = Object.getOwnPropertyDescriptor(Promise, Symbol.species);
    let promiseSpeciesHits = 0;
    try {{
      Object.defineProperty(Promise, Symbol.species, {{
        configurable: true,
        value: function() {{
          promiseSpeciesHits++;
          return {{ bypass: 'X'.repeat(500000) }};
        }},
      }});
      const p1 = rpc.exports.asyncSpeciesOk();
      if (!(p1 instanceof Promise) || (await p1) !== 'ok') {{
        throw new Error('RPC Promise[Symbol.species] non-capability attack escaped');
      }}
      await assertRejects('RPC asyncSpeciesHuge non-cap', () => rpc.exports.asyncSpeciesHuge(), 'byte cap');

      Object.defineProperty(Promise, Symbol.species, {{
        configurable: true,
        value: function(exec) {{
          promiseSpeciesHits++;
          exec(() => {{}}, () => {{}});
          return {{ bypass: 'Y'.repeat(500000) }};
        }},
      }});
      const p2 = rpc.exports.asyncSpeciesOk();
      if (!(p2 instanceof Promise) || (await p2) !== 'ok') {{
        throw new Error('RPC Promise[Symbol.species] capability attack escaped');
      }}
      await assertRejects('RPC asyncSpeciesHuge cap', () => rpc.exports.asyncSpeciesHuge(), 'byte cap');
      if (promiseSpeciesHits !== 0) {{
        throw new Error('RPC Promise[Symbol.species] was invoked ' + promiseSpeciesHits + ' times');
      }}

      Array.prototype.then = function(res) {{ res('T'.repeat(500000)); }};
      await assertRejects('RPC Array.prototype.then (pre-install)', () => rpc.exports.asyncArrayResult(), 'byte cap');
      delete Array.prototype.then;
      await assertRejects('RPC Array.prototype.then (post-resolve)', () => rpc.exports.asyncArrayPostResolveThen(), 'then');
    }} finally {{
      if (origPromiseSpeciesDesc) Object.defineProperty(Promise, Symbol.species, origPromiseSpeciesDesc);
      else delete Promise[Symbol.species];
      delete Array.prototype.then;
    }}
  }}
  passed++;

  // 11. String.prototype.charCodeAt and String.prototype.slice tampering fails closed!
  {{
    const origCharCodeAt = String.prototype.charCodeAt;
    const origStringSlice = String.prototype.slice;
    try {{
      String.prototype.charCodeAt = () => 65;
      assertThrows('RPC charCodeAt tamper on NUL bomb', () => rpc.exports.controlAmplify(), 'byte cap');
      String.prototype.slice = () => ({{ bypass: 'S'.repeat(500000) }});
      const safeErr = rpc.exports.smallError();
      if (safeErr.name !== 'Error' || safeErr.message !== 'tiny err') {{
        throw new Error('RPC String.prototype.slice tampering corrupted Error result');
      }}
    }} finally {{
      String.prototype.charCodeAt = origCharCodeAt;
      String.prototype.slice = origStringSlice;
    }}
  }}
  passed++;

  // 12. Output prototype toJSON / then tampering (shadowed prop, null-proto input,
  //     ArrayBuffer.prototype via TypedArray, and mid-traversal Proxy mutation) fails closed!
  {{
    try {{
      Array.prototype.then = function(res) {{ res('T'.repeat(500000)); }};
      assertThrows('RPC shadowed Array.prototype.then', () => rpc.exports.shadowedArrayThen(), 'then');
      assertThrows('RPC null-proto Array with Array.prototype.then', () => rpc.exports.nullProtoArray(), 'then');
      delete Array.prototype.then;

      ArrayBuffer.prototype.then = function(res) {{ res('B'.repeat(500000)); }};
      assertThrows('RPC Uint8Array with ArrayBuffer.prototype.then', () => rpc.exports.smallUint8Array(), 'then');
      delete ArrayBuffer.prototype.then;

      Array.prototype.toJSON = () => 'J'.repeat(500000);
      assertThrows('RPC shadowed Array.prototype.toJSON', () => rpc.exports.shadowedNestedArrayToJson(), 'toJSON');
      assertThrows('RPC null-proto Array with Array.prototype.toJSON', () => rpc.exports.nullProtoNestedArray(), 'toJSON');
      delete Array.prototype.toJSON;

      Object.prototype.toJSON = () => 'O'.repeat(500000);
      assertThrows('RPC null-proto Array with Object.prototype.toJSON', () => rpc.exports.nullProtoArray(), 'toJSON');
      delete Object.prototype.toJSON;

      ArrayBuffer.prototype.toJSON = () => 'A'.repeat(500000);
      assertThrows('RPC Uint8Array with ArrayBuffer.prototype.toJSON', () => rpc.exports.smallUint8Array(), 'toJSON');
      delete ArrayBuffer.prototype.toJSON;

      assertThrows('RPC mid-traversal Proxy Array.prototype.toJSON', () => rpc.exports.midTraversalProxyToJson(), 'toJSON');
      delete Array.prototype.toJSON;

      assertThrows('RPC mid-traversal Proxy Array.prototype.then', () => rpc.exports.midTraversalProxyThen(), 'then');
      delete Array.prototype.then;
    }} finally {{
      delete Array.prototype.then;
      delete Array.prototype.toJSON;
      delete Object.prototype.toJSON;
      delete ArrayBuffer.prototype.then;
      delete ArrayBuffer.prototype.toJSON;
    }}
  }}
  passed++;

  // 13. Returned Promise resists Promise.prototype.then & Promise.prototype.constructor tampering!
  {{
    const origProtoThen = Promise.prototype.then;
    const origProtoCatch = Promise.prototype.catch;
    const origProtoCtorDesc = Object.getOwnPropertyDescriptor(Promise.prototype, 'constructor');
    try {{
      Promise.prototype.then = function(res) {{ return res('P'.repeat(500000)); }};
      Promise.prototype.catch = function(res) {{ return res('C'.repeat(500000)); }};
      const ret1 = rpc.exports.asyncSpeciesOk();
      let thenSeen = null;
      await ret1.then(v => {{ thenSeen = v; }});
      if (thenSeen !== 'ok' || (await ret1) !== 'ok') {{
        throw new Error('RPC Promise.prototype.then tampering bypassed hardened Promise');
      }}

      const ret2 = rpc.exports.asyncSpeciesHuge();
      let errSeen = null;
      await ret2.then(
        () => {{ throw new Error('RPC oversized async fulfilled via .then'); }},
        err => {{ errSeen = String(err && err.message ? err.message : err); }}
      );
      if (!errSeen || !errSeen.includes('byte cap')) {{
        throw new Error('RPC oversized async .then rejection mismatch: ' + errSeen);
      }}
      let catchSeen = null;
      await ret2.catch(err => {{ catchSeen = String(err && err.message ? err.message : err); }});
      if (!catchSeen || !catchSeen.includes('byte cap')) {{
        throw new Error('RPC oversized async .catch rejection mismatch: ' + catchSeen);
      }}

      const preTamperRet = rpc.exports.asyncSpeciesOk();
      Promise.prototype.constructor = Object;
      if ((await preTamperRet) !== 'ok') {{
        throw new Error('RPC Promise.prototype.constructor tampering broke await on hardened Promise');
      }}
      let ctorThenSeen = null;
      await preTamperRet.then(v => {{ ctorThenSeen = v; }});
      if (ctorThenSeen !== 'ok') {{
        throw new Error('RPC Promise.prototype.constructor tampering broke .then on hardened Promise');
      }}
      await assertRejects('RPC Promise.prototype.constructor + .then pre-call tamper', () => rpc.exports.asyncSpeciesOk(), 'byte cap');
    }} finally {{
      Promise.prototype.then = origProtoThen;
      Promise.prototype.catch = origProtoCatch;
      if (origProtoCtorDesc) Object.defineProperty(Promise.prototype, 'constructor', origProtoCtorDesc);
    }}
  }}
  passed++;

  __emit(JSON.stringify({{ ok: true, passed }}));
}})().catch(err => {{
  __emit(JSON.stringify({{ ok: false, error: String(err && err.stack ? err.stack : err) }}));
  if (typeof process !== 'undefined' && process && typeof process.exit === 'function') {{
    process.exit(1);
  }}
  throw err;
}});
"#
    );

    let harness_path = temp.path().join("rpc_wrapper_regressions.js");
    fs::write(&harness_path, harness).unwrap();
    let stdout = JsRuntime::run_file(&harness_path).unwrap_or_else(|err| {
        panic!("_wrap_user_rpc_script executable JS regression failed: {err}")
    });
    let sentinel = parse_sentinel_json(&stdout);
    assert!(sentinel.get("passed").and_then(Value::as_u64).unwrap_or(0) >= 13);
}

#[test]
fn actual_agent_js_scan_write_and_hook_helpers_enforce_bounds_in_real_js_runtime() {
    let temp = TempDir::new().unwrap();
    let harness_path = temp.path().join("agent_ops_regressions.js");

    let harness = format!(
        r"'use strict';
const __emit = typeof print === 'function' && typeof console === 'undefined' ? print : console.log;
globalThis.rpc = {{ exports: {{}} }};
const sentRecords = [];
let scanMatchesVisited = 0;
let writeCalls = 0;

function makeFakePtr(addrNum, memBytes) {{
  return {{
    _addr: addrNum,
    _mem: memBytes || null,
    isNull() {{ return this._addr === 0; }},
    toString() {{ return '0x' + this._addr.toString(16); }},
    add(off) {{ return makeFakePtr(this._addr + off, this._mem); }},
    readU8() {{
      if (!this._mem) return 0;
      const idx = this._addr - 0x2000;
      return idx >= 0 && idx < this._mem.length ? this._mem[idx] : 0;
    }},
    readUtf8String(len) {{
      if (!this._mem) return '';
      const start = this._addr - 0x2000;
      const end = Math.min(this._mem.length, start + len);
      let out = '';
      for (let i = start; i < end; ) {{
        const b0 = this._mem[i++];
        if (b0 < 0x80) {{
          out += String.fromCharCode(b0);
        }} else if ((b0 & 0xe0) === 0xc0 && i < end) {{
          const b1 = this._mem[i++];
          if ((b1 & 0xc0) !== 0x80) throw new Error('invalid UTF-8 continuation');
          const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
          if (cp < 0x80) throw new Error('overlong UTF-8');
          out += String.fromCharCode(cp);
        }} else if ((b0 & 0xf0) === 0xe0 && i + 1 < end) {{
          const b1 = this._mem[i++];
          const b2 = this._mem[i++];
          if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) throw new Error('invalid UTF-8 continuation');
          const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
          if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) throw new Error('invalid UTF-8 code point');
          out += String.fromCharCode(cp);
        }} else if ((b0 & 0xf8) === 0xf0 && i + 2 < end) {{
          const b1 = this._mem[i++];
          const b2 = this._mem[i++];
          const b3 = this._mem[i++];
          if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {{
            throw new Error('invalid UTF-8 continuation');
          }}
          const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
          if (cp < 0x10000 || cp > 0x10ffff) throw new Error('invalid UTF-8 code point');
          const rel = cp - 0x10000;
          out += String.fromCharCode(0xd800 + (rel >> 10), 0xdc00 + (rel & 0x3ff));
        }} else {{
          throw new Error('truncated or invalid UTF-8 sequence');
        }}
      }}
      return out;
    }},
    writeByteArray() {{ writeCalls++; }},
  }};
}}

globalThis.ptr = function(raw) {{
  return makeFakePtr(parseInt(String(raw), 16));
}};
globalThis.send = function(payload) {{ sentRecords.push(payload); }};
globalThis.Process = {{
  enumerateModules() {{ return []; }},
  findModuleByName() {{ return null; }},
  enumerateRanges() {{ return []; }},
  enumerateThreads() {{ return []; }},
}};
globalThis.Module = {{ findGlobalExportByName() {{ return null; }} }};
globalThis.DebugSymbol = {{ fromName() {{ return null; }}, fromAddress() {{ return null; }} }};
globalThis.Memory = {{
  scan(addr, size, pattern, callbacks) {{
    for (let i = 0; i < 10000; i++) {{
      scanMatchesVisited++;
      const res = callbacks.onMatch(makeFakePtr(0x1000 + i * 4), 4);
      if (res === 'stop') return;
    }}
    callbacks.onComplete();
  }},
}};
const installedCallbacks = [];
globalThis.Interceptor = {{
  attach(addr, callbacks) {{
    installedCallbacks.push(callbacks);
    return {{ detach() {{}} }};
  }},
}};
globalThis.Thread = {{ backtrace() {{ return []; }} }};
globalThis.Backtracer = {{ ACCURATE: 1 }};

{FRIDA_AGENT_SOURCE}

(async function main() {{
  // 1. Memory.scan MUST return 'stop' immediately at limit (3 out of 10,000 matches).
  const matches = await rpc.exports.scan('0x1000', 4096, '48 8b', 3);
  if (matches.length !== 3 || scanMatchesVisited !== 3) {{
    throw new Error('scan did not stop immediately at limit: matches=' + matches.length + ' visited=' + scanMatchesVisited);
  }}

  // 2. write MUST reject oversized hex payload BEFORE calling writeByteArray.
  let writeThrew = false;
  try {{
    rpc.exports.write('0x1000', '90'.repeat(300000));
  }} catch (err) {{
    writeThrew = String(err.message).includes('byte cap');
  }}
  if (!writeThrew || writeCalls !== 0) {{
    throw new Error('oversized write was not rejected before writeByteArray');
  }}

  // 3. hook enforces MAX_HOOKS_PER_SESSION (128) and bounded UTF-8 string capture (512 bytes).
  for (let i = 0; i < 128; i++) {{
    rpc.exports.hook('0x' + (0x1000 + i * 8).toString(16), {{ nargs: 1, strings: [0] }});
  }}
  let hookCapThrew = false;
  try {{
    rpc.exports.hook('0x9000', {{}});
  }} catch (err) {{
    hookCapThrew = String(err.message).includes('max hook limit');
  }}
  if (!hookCapThrew) throw new Error('MAX_HOOKS_PER_SESSION was not enforced');

  // Trigger first hook with a 1024-byte non-NUL UTF-8 buffer (including multi-byte UTF-8 boundary).
  const bigBytes = new Uint8Array(1024);
  bigBytes.fill(0x41);
  // Place a 4-byte UTF-8 emoji straddling byte 510..514 so truncation must cleanly back off!
  bigBytes[510] = 0xf0;
  bigBytes[511] = 0x9f;
  bigBytes[512] = 0x98;
  bigBytes[513] = 0x80;
  installedCallbacks[0].onEnter.call({{ threadId: 7 }}, [makeFakePtr(0x2000, bigBytes)]);
  if (sentRecords.length !== 1 || !sentRecords[0].args || sentRecords[0].args[0].utf8.length !== 510) {{
    throw new Error('bounded UTF-8 hook read failed boundary truncation: ' + JSON.stringify(sentRecords));
  }}

  // Also verify an exact-boundary 4-byte UTF-8 emoji at bytes 508..512 is preserved intact!
  const exactEmojiBytes = new Uint8Array(1024);
  exactEmojiBytes.fill(0x41);
  exactEmojiBytes[508] = 0xf0;
  exactEmojiBytes[509] = 0x9f;
  exactEmojiBytes[510] = 0x98;
  exactEmojiBytes[511] = 0x80;
  installedCallbacks[0].onEnter.call({{ threadId: 8 }}, [makeFakePtr(0x2000, exactEmojiBytes)]);
  if (
    sentRecords.length !== 2 ||
    !sentRecords[1].args ||
    sentRecords[1].args[0].utf8.length !== 510 ||
    !sentRecords[1].args[0].utf8.endsWith('\uD83D\uDE00')
  ) {{
    throw new Error('bounded UTF-8 hook read failed exact-boundary 4-byte emoji decode: ' + JSON.stringify(sentRecords[1]));
  }}

  __emit(JSON.stringify({{ ok: true, passed: 4 }}));
}})().catch(err => {{
  __emit(JSON.stringify({{ ok: false, error: String(err && err.stack ? err.stack : err) }}));
  if (typeof process !== 'undefined' && process && typeof process.exit === 'function') {{
    process.exit(1);
  }}
  throw err;
}});
",
    );

    fs::write(&harness_path, harness).unwrap();
    let stdout = JsRuntime::run_file(&harness_path)
        .unwrap_or_else(|err| panic!("agent.js scan/write/hook regression failed: {err}"));
    let sentinel = parse_sentinel_json(&stdout);
    assert_eq!(sentinel.get("passed").and_then(Value::as_u64), Some(4));
}

#[test]
fn worker_op_load_invokes_wrap_user_rpc_script_and_enforces_cap_in_boa() {
    let python = find_python3();
    let temp = TempDir::new().unwrap();
    let worker_py = temp.path().join("worker_op_load_check.py");
    fs::write(&worker_py, FRIDA_WORKER_SCRIPT).unwrap();

    let stub_dir = temp.path().join("frida_stub_op_load");
    let pkg_dir = stub_dir.join("frida");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("__init__.py"),
        r#"
__version__ = "17.17.0"
CREATED_SCRIPTS = []

class _Script:
    def __init__(self, source, name):
        self.source = source
        self.name = name
    def on(self, _event, _cb):
        pass
    def load(self):
        pass
    def unload(self):
        pass

class _Session:
    def __init__(self, pid):
        self.pid = pid
        self.is_detached = False
    def on(self, _event, _cb):
        pass
    def create_script(self, source, name=None):
        CREATED_SCRIPTS.append((name, source))
        return _Script(source, name)
    def detach(self):
        self.is_detached = True

class _Proc:
    def __init__(self, pid):
        self.pid = pid
        self.name = "target_app"
        self.parameters = {"path": "/workspace/target_app", "started": "2026-12-28T09:00:00Z", "uid": 1000}

class _Device:
    id = "local"
    name = "Local System"
    type = "local"
    def on(self, _event, _cb):
        pass
    def enumerate_processes(self, pids=None, scope="minimal"):
        return [_Proc(4242)]
    def attach(self, pid):
        return _Session(pid)

def get_local_device():
    return _Device()
"#,
    )
    .unwrap();

    let user_src = r#"
rpc.exports = {
  small() { return { ok: 7 }; },
  huge() { return "H".repeat(100000); },
};
"#;
    let user_src_path = temp.path().join("op_load_user.js");
    fs::write(&user_src_path, user_src).unwrap();

    let driver = r#"
import importlib.util, pathlib, sys
import frida

worker_path, user_path = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("oms_worker_op_load", worker_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

user_src = pathlib.Path(user_path).read_text(encoding="utf-8")
worker = mod.Worker()
attached = worker.op_attach({"pid": 4242, "device": "local"})
loaded = worker.op_load({"session": attached["id"], "name": "user-cap-check", "source": user_src})
assert loaded["name"] == "user-cap-check", loaded

user_scripts = [src for name, src in frida.CREATED_SCRIPTS if name == "user-cap-check"]
assert len(user_scripts) == 1, f"expected 1 loaded user script, got {len(user_scripts)}"
captured = user_scripts[0]
expected = mod._wrap_user_rpc_script(user_src, 1024)
assert captured != user_src, "Worker.op_load passed unwrapped user source to create_script"
assert captured == expected, "Worker.op_load did not invoke _wrap_user_rpc_script with configured cap"
sys.stdout.write(captured)
"#;
    let output = Command::new(&python)
        .args([
            "-c",
            driver,
            &worker_py.to_string_lossy(),
            &user_src_path.to_string_lossy(),
        ])
        .env("PYTHONPATH", &stub_dir)
        .env("OMS_FRIDA_MAX_RPC_RESULT_BYTES", "1024")
        .output()
        .expect("failed executing Python Worker.op_load check");
    assert!(
        output.status.success(),
        "Python Worker.op_load check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let captured_wrapped =
        String::from_utf8(output.stdout).expect("captured wrapped source must be UTF-8");

    let harness = format!(
        r"'use strict';
globalThis.rpc = {{ exports: {{}} }};
{captured_wrapped}
const okVal = rpc.exports.small();
if (!okVal || okVal.ok !== 7) {{
  throw new Error('bounded op_load export failed');
}}
let threwCap = false;
try {{
  rpc.exports.huge();
}} catch (err) {{
  threwCap = String(err && err.message ? err.message : err).includes('byte cap');
}}
if (!threwCap) {{
  throw new Error('Worker.op_load wrapped script did not enforce 1024-byte cap');
}}
console.log(JSON.stringify({{ ok: true, passed: 2 }}));
"
    );
    let harness_path = temp.path().join("op_load_boa_check.js");
    fs::write(&harness_path, harness).unwrap();
    let stdout = JsRuntime::run_file(&harness_path)
        .unwrap_or_else(|err| panic!("Worker.op_load Boa execution failed: {err}"));
    let sentinel = parse_sentinel_json(&stdout);
    assert_eq!(sentinel.get("passed").and_then(Value::as_u64), Some(2));
}

#[test]
fn real_frida_quickjs_executes_actual_agent_and_rpc_bounders_when_frida_installed() {
    let python = find_python3();
    let probe = Command::new(&python)
        .args(["-c", "import frida; print(frida.__version__)"])
        .output();
    let Ok(probe_out) = probe else {
        return;
    };
    if !probe_out.status.success() {
        // CI runners without `frida` installed still execute all mandatory real-JS-engine tests above.
        return;
    }

    let temp = TempDir::new().unwrap();
    let worker_py = temp.path().join("worker_frida_check.py");
    fs::write(&worker_py, FRIDA_WORKER_SCRIPT).unwrap();

    let driver = r#"
import importlib.util, json, subprocess, sys, time
import frida

spec = importlib.util.spec_from_file_location("oms_worker_real", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(15)"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
time.sleep(0.15)
dev = frida.get_local_device()
session = None
try:
    session = dev.attach(child.pid)
except Exception as exc:
    # Restricted ptrace/sandbox environments cannot attach to a local child; skip cleanly.
    child.kill()
    child.wait()
    print(json.dumps({"skipped": True, "reason": str(exc)}))
    sys.exit(0)

try:
    agent = session.create_script(mod.AGENT_SOURCE, name="oms-agent")
    agent.load()
    ok_eval = agent.exports_sync.evaluate("({ ok: 123, label: 'frida-qjs' })", 1024)
    assert ok_eval == {"ok": 123, "label": "frida-qjs"}, ok_eval

    for expr in [
        "'A'.repeat(100000)",
        "new Array(10000000)",
        "(() => { let a = 'x'; for (let i = 0; i < 20; i++) a = [a, a]; return a; })()",
        "({ toJSON() { return 'B'.repeat(100000); } })",
        "({ get boom() { return 'G'.repeat(100000); } })",
        "({ get then() { return cb => cb('ok'); } })",
        "(() => { class E extends Error { get message() { return 'E'.repeat(100000); } } return new E(); })()",
        "(() => { const b = new ArrayBuffer(2 * 1024 * 1024); let n = 0; Object.defineProperty(b, 'byteLength', { get() { return n++ === 0 ? 0 : 2 * 1024 * 1024; } }); return b; })()",
        "new ArrayBuffer(10 * 1024 * 1024)",
    ]:
        failed = False
        try:
            agent.exports_sync.evaluate(expr, 1024)
        except Exception:
            failed = True
        assert failed, f"real Frida QuickJS evaluate failed to reject {expr}"

    wrapped_src = mod._wrap_user_rpc_script(
        """
rpc.exports = {
  okVal() { return { ok: true }; },
  hugeStr() { return 'R'.repeat(100000); },
  async hugeAsync() { return 'Q'.repeat(100000); },
  hugeBuf() { return new Uint8Array(10 * 1024 * 1024); },
  lazyGetter() { return { get boom() { return 'G'.repeat(100000); } }; },
};
rpc.exports.lateAdded = () => 'L'.repeat(100000);
""",
        1024,
    )
    user_script = session.create_script(wrapped_src, name="user-bounded")
    user_script.load()
    assert user_script.exports_sync.ok_val() == {"ok": True}
    for meth in ("huge_str", "huge_async", "huge_buf", "lazy_getter", "late_added"):
        failed = False
        try:
            getattr(user_script.exports_sync, meth)()
        except Exception:
            failed = True
        assert failed, f"real Frida QuickJS wrapped RPC export failed to reject {meth}"
    user_script.unload()
    agent.unload()
    print(json.dumps({"ok": True, "frida": frida.__version__}))
finally:
    try:
        session.detach()
    except Exception:
        pass
    try:
        child.kill()
        child.wait(timeout=5)
    except Exception:
        pass
"#;
    let output = Command::new(&python)
        .args(["-c", driver, &worker_py.to_string_lossy()])
        .output()
        .expect("failed executing real Frida QuickJS verification driver");
    assert!(
        output.status.success(),
        "real Frida QuickJS test failed!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let last_line = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .expect("real Frida QuickJS driver must emit JSON output");
    let parsed: Value = serde_json::from_str(last_line.trim()).unwrap();
    assert!(
        parsed.get("ok") == Some(&Value::Bool(true))
            || parsed.get("skipped") == Some(&Value::Bool(true)),
        "unexpected real Frida QuickJS output: {parsed}"
    );
}
