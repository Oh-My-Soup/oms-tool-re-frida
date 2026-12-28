//! Executable JavaScript and Frida allocation regression tests for the target-side
//! pre-allocation bounders in `FRIDA_AGENT_SOURCE` (`measureAndValidateResult`) and
//! `FRIDA_WORKER_SCRIPT` (`_wrap_user_rpc_script` -> `__omsBoundResult` / `__omsWrapExports`).
//!
//! Instead of source-text string checks or Python fakes, every test executes the ACTUAL
//! embedded JavaScript agent and ACTUAL wrapped user RPC script emitted by the Python worker
//! inside a real JavaScript engine (`node`, `bun`, `deno`, `qjs`, or macOS `jsc`) — and
//! additionally executes them inside real Frida's `QuickJS` runtime whenever `frida` is available.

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

use oms_tool_re_frida::{FRIDA_AGENT_SOURCE, FRIDA_WORKER_SCRIPT};
use serde_json::Value;
use tempfile::TempDir;

#[derive(Debug, Clone)]
struct JsRuntime {
    program: PathBuf,
    prefix_args: Vec<String>,
    kind: &'static str,
}

impl JsRuntime {
    fn run_file(&self, script_path: &Path) -> Result<String, String> {
        let mut cmd = Command::new(&self.program);
        for arg in &self.prefix_args {
            cmd.arg(arg);
        }
        cmd.arg(script_path);
        let output = cmd.output().map_err(|err| {
            format!(
                "failed launching JS runtime `{}` ({}): {err}",
                self.program.display(),
                self.kind
            )
        })?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(format!(
                "JS runtime `{}` ({}) exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                self.program.display(),
                self.kind,
                output.status.code()
            ));
        }
        Ok(stdout)
    }
}

fn verify_js_runtime(candidate: &JsRuntime) -> bool {
    let Ok(temp) = TempDir::new() else {
        return false;
    };
    let probe = temp.path().join("probe.js");
    let script = "const __p = typeof print === 'function' && typeof console === 'undefined' ? print : console.log; __p(JSON.stringify({ ok: typeof Proxy === 'function' && typeof BigInt === 'function' && typeof ArrayBuffer === 'function' }));";
    if fs::write(&probe, script).is_err() {
        return false;
    }
    let Ok(out) = candidate.run_file(&probe) else {
        return false;
    };
    out.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .and_then(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .is_some_and(|val| val.get("ok") == Some(&Value::Bool(true)))
}

fn find_js_runtime() -> JsRuntime {
    let mut candidates: Vec<JsRuntime> = Vec::new();
    let names: &[(&str, &[&str], &str)] = if cfg!(windows) {
        &[
            ("node.exe", &[], "node"),
            ("bun.exe", &[], "bun"),
            ("deno.exe", &["run", "--no-prompt"], "deno"),
            ("qjs.exe", &[], "qjs"),
        ]
    } else {
        &[
            ("node", &[], "node"),
            ("bun", &[], "bun"),
            ("deno", &["run", "--no-prompt"], "deno"),
            ("qjs", &[], "qjs"),
        ]
    };

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for (exe, prefix, kind) in names {
                let full = dir.join(exe);
                if full.is_file() {
                    candidates.push(JsRuntime {
                        program: full,
                        prefix_args: prefix.iter().map(|item| (*item).to_owned()).collect(),
                        kind,
                    });
                }
            }
        }
    }

    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        for (dir1, dir2, bin) in [(".local", "bin", "bun"), (".bun", "bin", "bun")] {
            let candidate = home_path.join(dir1).join(dir2).join(bin);
            if candidate.is_file() {
                candidates.push(JsRuntime {
                    program: candidate,
                    prefix_args: Vec::new(),
                    kind: "bun",
                });
            }
        }
    }

    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let win_bun = PathBuf::from(profile)
            .join(".bun")
            .join("bin")
            .join("bun.exe");
        if win_bun.is_file() {
            candidates.push(JsRuntime {
                program: win_bun,
                prefix_args: Vec::new(),
                kind: "bun",
            });
        }
    }

    #[cfg(target_os = "macos")]
    for mac_path in [
        "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc",
        "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/jsc",
    ] {
        let mac_jsc = PathBuf::from(mac_path);
        if mac_jsc.is_file() {
            candidates.push(JsRuntime {
                program: mac_jsc,
                prefix_args: Vec::new(),
                kind: "jsc",
            });
        }
    }

    for candidate in candidates {
        if verify_js_runtime(&candidate) {
            return candidate;
        }
    }

    panic!(
        "no working JavaScript runtime (node/bun/deno/qjs/jsc) found to execute actual target-side JS bounders"
    );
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
    let runtime = find_js_runtime();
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

  // 5. Huge sparse array (10,000,000 length) rejected in O(1) without iterating 10M entries.
  const t0 = Date.now();
  assertThrows('sparse 10M array', () => rpc.exports.evaluate('new Array(10000000)', 1024), 'byte cap');
  if (Date.now() - t0 > 1000) throw new Error('sparse array check was not O(1)');
  passed++;

  // 6. Deep nesting (> MAX_RESULT_DEPTH = 32) rejected.
  assertThrows(
    'deep nesting',
    () => rpc.exports.evaluate('(() => {{ let n = 1; for (let i = 0; i < 40; i++) n = [n]; return n; }})()', 65536),
    'nesting depth'
  );
  passed++;

  // 7. Exponential DAG blowup bomb (2^20 = 1,048,576 leaf visits) stopped at MAX_RESULT_NODES.
  const tDag = Date.now();
  assertThrows(
    'dag blowup bomb',
    () => rpc.exports.evaluate('(() => {{ let a = "x"; for (let i = 0; i < 20; i++) a = [a, a]; return a; }})()', 65536),
    'cap'
  );
  if (Date.now() - tDag > 1500) throw new Error('DAG blowup was not bounded promptly');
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
    let stdout = runtime
        .run_file(&harness_path)
        .unwrap_or_else(|err| panic!("agent.js executable JS regression failed: {err}"));
    let sentinel = parse_sentinel_json(&stdout);
    assert!(sentinel.get("passed").and_then(Value::as_u64).unwrap_or(0) >= 18);
}

#[test]
fn actual_worker_rpc_wrapper_enforces_preallocation_caps_in_real_js_runtime() {
    let runtime = find_js_runtime();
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
    let stdout = runtime.run_file(&harness_path).unwrap_or_else(|err| {
        panic!("_wrap_user_rpc_script executable JS regression failed: {err}")
    });
    let sentinel = parse_sentinel_json(&stdout);
    assert!(sentinel.get("passed").and_then(Value::as_u64).unwrap_or(0) >= 7);
}

#[test]
fn actual_agent_js_scan_write_and_hook_helpers_enforce_bounds_in_real_js_runtime() {
    let runtime = find_js_runtime();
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
      const slice = this._mem.slice(0, len);
      if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(slice);
      return Buffer.from(slice).toString('utf8');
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
  if (typeof TextDecoder !== 'undefined' || typeof Buffer !== 'undefined') {{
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
  }}

  __emit(JSON.stringify({{ ok: true, passed: 3 }}));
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
    let stdout = runtime
        .run_file(&harness_path)
        .unwrap_or_else(|err| panic!("agent.js scan/write/hook regression failed: {err}"));
    parse_sentinel_json(&stdout);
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
