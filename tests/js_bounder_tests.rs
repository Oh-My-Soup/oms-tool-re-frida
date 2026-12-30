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

{FRIDA_AGENT_SOURCE}

function assertThrows(label, fn, expectedSubstr) {{
  let threw = false;
  try {{
    fn();
  }} catch (err) {{
    threw = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!threw) throw new Error(label + ': expected throw');
}}

async function assertRejects(label, fn, expectedSubstr) {{
  let rejected = false;
  try {{
    await fn();
  }} catch (err) {{
    rejected = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!rejected) throw new Error(label + ': expected rejection');
}}

(async function main() {{
  let passed = 0;

  if (rpc.exports.evaluate('42', 1024) !== 42) throw new Error('number result mismatch');
  if (rpc.exports.evaluate('"ok"', 1024) !== 'ok') throw new Error('string result mismatch');
  if (rpc.exports.evaluate('true', 1024) !== true) throw new Error('boolean result mismatch');
  if (rpc.exports.evaluate('null', 1024) !== null) throw new Error('null result mismatch');
  if (rpc.exports.evaluate('123n', 1024) !== '123') throw new Error('bigint result mismatch');
  passed++;

  const safe = rpc.exports.evaluate(
    'omsResult.object().set("a", 1).set("nested", omsResult.array().push(true).push(null).push("x"))',
    1024
  );
  if (safe.a !== 1 || safe.nested.length !== 3 || safe.nested[2] !== 'x') {{
    throw new Error('explicit safe result mismatch');
  }}
  if (Object.getPrototypeOf(safe) !== null || Object.getPrototypeOf(safe.nested) !== null) {{
    throw new Error('safe structured results must have null prototypes');
  }}
  const asyncSafe = await rpc.exports.evaluate(
    'omsResult.resolve(omsResult.object().set("async", 7))',
    1024
  );
  if (asyncSafe.async !== 7) throw new Error('explicit safe async result mismatch');
  passed++;

  const bytes = rpc.exports.evaluate(
    '(() => {{ const b = new ArrayBuffer(4); const v = new Uint8Array(b); v[0] = 3; v[3] = 9; return b; }})()',
    1024
  );
  const typed = rpc.exports.evaluate('new Uint8Array([4, 5, 6])', 1024);
  const view = rpc.exports.evaluate(
    'new DataView(new Uint8Array([8, 7, 6, 5]).buffer, 1, 2)',
    1024
  );
  if (
    bytes.byteLength !== 4 ||
    new Uint8Array(bytes)[0] !== 3 ||
    new Uint8Array(bytes)[3] !== 9 ||
    typed.byteLength !== 3 ||
    new Uint8Array(typed)[2] !== 6 ||
    view.byteLength !== 2 ||
    new Uint8Array(view)[0] !== 7
  ) {{
    throw new Error('byte result mismatch');
  }}
  passed++;

  assertThrows('huge string', () => rpc.exports.evaluate('"A".repeat(100000)', 1024), 'byte cap');
  assertThrows('escaped string', () => rpc.exports.evaluate('"\\u0000".repeat(300)', 1024), 'byte cap');
  assertThrows('huge bigint', () => rpc.exports.evaluate('1n << 1000000n', 1024), 'byte cap');
  assertThrows(
    'huge byte buffer',
    () => rpc.exports.evaluate('new ArrayBuffer(10 * 1024 * 1024)', 1024),
    'byte cap'
  );
  await assertRejects(
    'huge safe async string',
    () => rpc.exports.evaluate('omsResult.resolve("P".repeat(5000))', 1024),
    'byte cap'
  );
  passed++;

  assertThrows(
    'safe result depth',
    () => rpc.exports.evaluate(
      '(() => {{ let n = 1; for (let i = 0; i < 40; i++) n = omsResult.array().push(n); return n; }})()',
      65536
    ),
    'nesting depth'
  );
  assertThrows(
    'safe result work cap',
    () => rpc.exports.evaluate(
      'omsResult.array(4097)',
      65536
    ),
    'work count exceeded cap 4096'
  );
  assertThrows(
    'safe result cycle',
    () => rpc.exports.evaluate(
      '(() => {{ const a = omsResult.array(); a.push(a); return a; }})()',
      4096
    ),
    'circular reference'
  );
  passed++;

  assertThrows('plain object rejected', () => rpc.exports.evaluate('({{ a: 1 }})', 1024), 'object form is unsupported');
  assertThrows('plain array rejected', () => rpc.exports.evaluate('[1, 2, 3]', 1024), 'object form is unsupported');
  assertThrows('Error rejected', () => rpc.exports.evaluate('new Error("x")', 1024), 'object form is unsupported');
  assertThrows('Date rejected', () => rpc.exports.evaluate('new Date()', 1024), 'object form is unsupported');
  assertThrows('Map rejected', () => rpc.exports.evaluate('new Map()', 1024), 'object form is unsupported');
  assertThrows('native Promise rejected', () => rpc.exports.evaluate('Promise.resolve("x")', 1024), 'object form is unsupported');
  passed++;

  globalThis.__metaTrapHits = 0;
  globalThis.__instanceTrapHits = 0;
  const trapSource = `(() => {{
    const p = new Proxy({{}}, {{
      getPrototypeOf() {{
        globalThis.__metaTrapHits++;
        return Object.prototype;
      }},
      ownKeys() {{
        globalThis.__metaTrapHits++;
        return new Array(100000).fill("x");
      }},
      getOwnPropertyDescriptor() {{
        globalThis.__metaTrapHits++;
        return {{ configurable: true, enumerable: true, value: "X".repeat(1000000) }};
      }},
      get() {{
        globalThis.__metaTrapHits++;
        return "G".repeat(1000000);
      }},
    }});
    return p;
  }})()`;
  const trapBufferSource = `new Proxy(new ArrayBuffer(8), {{
    getPrototypeOf() {{
      globalThis.__metaTrapHits++;
      return ArrayBuffer.prototype;
    }},
    ownKeys() {{
      globalThis.__metaTrapHits++;
      return new Array(100000).fill("x");
    }},
    getOwnPropertyDescriptor() {{
      globalThis.__metaTrapHits++;
      return {{ configurable: true, enumerable: true, value: 1 }};
    }},
    get() {{
      globalThis.__metaTrapHits++;
      return "G".repeat(1000000);
    }},
  }})`;
  const constructors = [Date, Error, Map, Set];
  const savedHasInstance = constructors.map(
    ctor => Object.getOwnPropertyDescriptor(ctor, Symbol.hasInstance)
  );
  try {{
    for (const ctor of constructors) {{
      Object.defineProperty(ctor, Symbol.hasInstance, {{
        configurable: true,
        value() {{
          globalThis.__instanceTrapHits++;
          throw new Error('Symbol.hasInstance trap invoked');
        }},
      }});
    }}
    assertThrows(
      'Proxy meta traps',
      () => rpc.exports.evaluate(trapSource, 1024),
      'object form is unsupported'
    );
    assertThrows(
      'Proxy-wrapped ArrayBuffer',
      () => rpc.exports.evaluate(trapBufferSource, 1024),
      'object form is unsupported'
    );
  }} finally {{
    constructors.forEach((ctor, idx) => {{
      const desc = savedHasInstance[idx];
      if (desc) Object.defineProperty(ctor, Symbol.hasInstance, desc);
      else delete ctor[Symbol.hasInstance];
    }});
  }}
  if (globalThis.__metaTrapHits !== 0 || globalThis.__instanceTrapHits !== 0) {{
    throw new Error(
      'attacker meta trap invoked: ' +
      globalThis.__metaTrapHits +
      '/' +
      globalThis.__instanceTrapHits
    );
  }}
  passed++;

  let keysHits = 0;
  const origKeys = Object.keys;
  Object.keys = function() {{
    keysHits++;
    return new Array(100000).fill('x');
  }};
  try {{
    const safeNoKeys = rpc.exports.evaluate('omsResult.object().set("ok", 1)', 1024);
    if (safeNoKeys.ok !== 1) throw new Error('safe result under Object.keys tamper failed');
  }} finally {{
    Object.keys = origKeys;
  }}
  if (keysHits !== 0) throw new Error('Object.keys was invoked by result bounder');
  passed++;

  const origAbSpecies = Object.getOwnPropertyDescriptor(ArrayBuffer, Symbol.species);
  const origTaSpecies = Object.getOwnPropertyDescriptor(Uint8Array, Symbol.species);
  globalThis.__speciesHits = 0;
  try {{
    Object.defineProperty(ArrayBuffer, Symbol.species, {{
      configurable: true,
      value() {{
        globalThis.__speciesHits++;
        return new ArrayBuffer(10 * 1024 * 1024);
      }},
    }});
    Object.defineProperty(Uint8Array, Symbol.species, {{
      configurable: true,
      value() {{
        globalThis.__speciesHits++;
        return new Uint8Array(10 * 1024 * 1024);
      }},
    }});
    const copied = rpc.exports.evaluate('new Uint8Array([1, 2, 3])', 1024);
    if (copied.byteLength !== 3 || new Uint8Array(copied)[1] !== 2) {{
      throw new Error('species-safe byte copy failed');
    }}
  }} finally {{
    if (origAbSpecies) Object.defineProperty(ArrayBuffer, Symbol.species, origAbSpecies);
    else delete ArrayBuffer[Symbol.species];
    if (origTaSpecies) Object.defineProperty(Uint8Array, Symbol.species, origTaSpecies);
    else delete Uint8Array[Symbol.species];
  }}
  if (globalThis.__speciesHits !== 0) throw new Error('Symbol.species invoked');
  passed++;

  __emit(JSON.stringify({{ ok: true, passed }}));
}})().catch(err => {{
  __emit(JSON.stringify({{ ok: false, error: String(err && err.stack ? err.stack : err) }}));
  throw err;
}});
"#
    );

    fs::write(&harness_path, harness).unwrap();
    let stdout = JsRuntime::run_file(&harness_path)
        .unwrap_or_else(|err| panic!("agent.js executable JS regression failed: {err}"));
    let sentinel = parse_sentinel_json(&stdout);
    assert!(sentinel.get("passed").and_then(Value::as_u64).unwrap_or(0) >= 9);
}

#[test]
fn actual_worker_rpc_wrapper_enforces_preallocation_caps_in_real_js_runtime() {
    let python = find_python3();
    let temp = TempDir::new().unwrap();
    let user_script = r#"
rpc.exports.okScalar = function(x) { return x * 2; };
rpc.exports.okSync = function(x) {
  return omsResult.object()
    .set("doubled", x * 2)
    .set("nested", omsResult.array().push(true).push("ok"));
};
rpc.exports.okAsync = function(x) {
  return omsResult.resolve(omsResult.object().set("asyncDoubled", x * 2));
};
rpc.exports.okBytes = function() { return new Uint8Array([3, 4, 5]); };
rpc.exports.hugeSync = function() { return "A".repeat(100000); };
rpc.exports.hugeAsync = function() { return omsResult.resolve("B".repeat(100000)); };
rpc.exports.deepSafe = function() {
  let n = "leaf";
  for (let i = 0; i < 40; i++) n = omsResult.array().push(n);
  return n;
};
rpc.exports.workBomb = function() { return omsResult.array(4097); };
rpc.exports.cycle = function() {
  const a = omsResult.array();
  a.push(a);
  return a;
};
rpc.exports.plainObject = function() { return { unsafe: true }; };
rpc.exports.plainArray = function() { return [1, 2, 3]; };
rpc.exports.nativePromise = function() { return Promise.resolve("unsafe"); };
rpc.exports.hugeBuffer = function() { return new ArrayBuffer(10 * 1024 * 1024); };
rpc.exports.proxyResult = function() {
  return new Proxy({}, {
    getPrototypeOf() {
      globalThis.__rpcMetaTrapHits++;
      return Object.prototype;
    },
    ownKeys() {
      globalThis.__rpcMetaTrapHits++;
      return new Array(100000).fill("x");
    },
    getOwnPropertyDescriptor() {
      globalThis.__rpcMetaTrapHits++;
      return { configurable: true, enumerable: true, value: "X".repeat(1000000) };
    },
    get() {
      globalThis.__rpcMetaTrapHits++;
      return "G".repeat(1000000);
    },
  });
};
rpc.exports.proxyBuffer = function() {
  return new Proxy(new ArrayBuffer(8), {
    getPrototypeOf() {
      globalThis.__rpcMetaTrapHits++;
      return ArrayBuffer.prototype;
    },
    ownKeys() {
      globalThis.__rpcMetaTrapHits++;
      return new Array(100000).fill("x");
    },
    getOwnPropertyDescriptor() {
      globalThis.__rpcMetaTrapHits++;
      return { configurable: true, enumerable: true, value: 1 };
    },
    get() {
      globalThis.__rpcMetaTrapHits++;
      return "G".repeat(1000000);
    },
  });
};
Object.defineProperty(rpc.exports, "definedLater", {
  value: function() { return "D".repeat(100000); },
  enumerable: true,
  configurable: true,
});
"#;
    let wrapped = generate_actual_wrapped_rpc_script(temp.path(), &python, user_script, 1024);

    let harness = format!(
        r#"'use strict';
const __emit = typeof print === 'function' && typeof console === 'undefined' ? print : console.log;
globalThis.rpc = {{ exports: {{}} }};
globalThis.__rpcMetaTrapHits = 0;
globalThis.__rpcInstanceTrapHits = 0;

{wrapped}

function assertThrows(label, fn, expectedSubstr) {{
  let threw = false;
  try {{
    fn();
  }} catch (err) {{
    threw = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!threw) throw new Error(label + ': expected throw');
}}

async function assertRejects(label, fn, expectedSubstr) {{
  let rejected = false;
  try {{
    await fn();
  }} catch (err) {{
    rejected = true;
    const msg = String(err && err.message ? err.message : err);
    if (expectedSubstr && !msg.includes(expectedSubstr)) {{
      throw new Error(label + ': expected "' + expectedSubstr + '", got: ' + msg);
    }}
  }}
  if (!rejected) throw new Error(label + ': expected rejection');
}}

(async function main() {{
  let passed = 0;

  if (
    typeof rpc.exports.hasOwnProperty !== 'function' ||
    !rpc.exports.hasOwnProperty('okSync') ||
    rpc.exports.hasOwnProperty('toString') ||
    rpc.exports.toString !== undefined
  ) {{
    throw new Error('bounded rpc.exports registry contract broken');
  }}
  if (rpc.exports.okScalar(9) !== 18) throw new Error('scalar RPC mismatch');
  const sync = rpc.exports.okSync(21);
  if (
    sync.doubled !== 42 ||
    sync.nested.length !== 2 ||
    sync.nested[1] !== 'ok' ||
    Object.getPrototypeOf(sync) !== null ||
    Object.getPrototypeOf(sync.nested) !== null
  ) {{
    throw new Error('safe structured RPC mismatch');
  }}
  const asyncResult = await rpc.exports.okAsync(21);
  if (asyncResult.asyncDoubled !== 42) throw new Error('safe async RPC mismatch');
  const bytes = rpc.exports.okBytes();
  if (bytes.byteLength !== 3 || new Uint8Array(bytes)[2] !== 5) {{
    throw new Error('byte RPC mismatch');
  }}
  passed++;

  assertThrows('huge sync', () => rpc.exports.hugeSync(), 'byte cap');
  await assertRejects('huge async', () => rpc.exports.hugeAsync(), 'byte cap');
  assertThrows('huge buffer', () => rpc.exports.hugeBuffer(), 'byte cap');
  assertThrows('defineProperty export', () => rpc.exports.definedLater(), 'byte cap');
  passed++;

  assertThrows('safe depth', () => rpc.exports.deepSafe(), 'nesting depth');
  assertThrows('safe work cap', () => rpc.exports.workBomb(), 'work count exceeded cap 4096');
  assertThrows('safe cycle', () => rpc.exports.cycle(), 'circular reference');
  passed++;

  assertThrows('plain object', () => rpc.exports.plainObject(), 'object form is unsupported');
  assertThrows('plain array', () => rpc.exports.plainArray(), 'object form is unsupported');
  assertThrows('native Promise', () => rpc.exports.nativePromise(), 'object form is unsupported');
  passed++;

  const constructors = [Date, Error, Map, Set];
  const savedHasInstance = constructors.map(
    ctor => Object.getOwnPropertyDescriptor(ctor, Symbol.hasInstance)
  );
  try {{
    for (const ctor of constructors) {{
      Object.defineProperty(ctor, Symbol.hasInstance, {{
        configurable: true,
        value() {{
          globalThis.__rpcInstanceTrapHits++;
          throw new Error('Symbol.hasInstance trap invoked');
        }},
      }});
    }}
    assertThrows('Proxy result', () => rpc.exports.proxyResult(), 'object form is unsupported');
    assertThrows('Proxy byte result', () => rpc.exports.proxyBuffer(), 'object form is unsupported');
  }} finally {{
    constructors.forEach((ctor, idx) => {{
      const desc = savedHasInstance[idx];
      if (desc) Object.defineProperty(ctor, Symbol.hasInstance, desc);
      else delete ctor[Symbol.hasInstance];
    }});
  }}
  if (globalThis.__rpcMetaTrapHits !== 0 || globalThis.__rpcInstanceTrapHits !== 0) {{
    throw new Error(
      'RPC result bounder invoked attacker meta trap: ' +
      globalThis.__rpcMetaTrapHits +
      '/' +
      globalThis.__rpcInstanceTrapHits
    );
  }}
  passed++;

  const hostileExports = new Proxy({{}}, {{
    getPrototypeOf() {{
      globalThis.__rpcMetaTrapHits++;
      return Object.prototype;
    }},
    ownKeys() {{
      globalThis.__rpcMetaTrapHits++;
      return new Array(100000).fill('x');
    }},
    getOwnPropertyDescriptor() {{
      globalThis.__rpcMetaTrapHits++;
      return {{ configurable: true, enumerable: true, value: 1 }};
    }},
  }});
  assertThrows(
    'opaque rpc.exports replacement',
    () => {{ rpc.exports = hostileExports; }},
    'assigning rpc.exports objects is forbidden'
  );
  if (globalThis.__rpcMetaTrapHits !== 0) {{
    throw new Error('rpc.exports replacement inspected hostile object');
  }}
  assertThrows(
    'rpc.exports accessor',
    () => Object.defineProperty(rpc.exports, 'evil', {{ get() {{ return 1; }} }}),
    'accessor properties on rpc.exports are forbidden'
  );
  assertThrows(
    'rpc.exports prototype',
    () => Object.setPrototypeOf(rpc.exports, {{}}),
    'mutating rpc.exports prototype is forbidden'
  );
  passed++;

  let keysHits = 0;
  const origKeys = Object.keys;
  Object.keys = function() {{
    keysHits++;
    return new Array(100000).fill('x');
  }};
  try {{
    const noKeys = rpc.exports.okSync(2);
    if (noKeys.doubled !== 4) throw new Error('Object.keys tamper corrupted safe result');
  }} finally {{
    Object.keys = origKeys;
  }}
  if (keysHits !== 0) throw new Error('RPC result bounder invoked Object.keys');
  passed++;

  const origAbSpecies = Object.getOwnPropertyDescriptor(ArrayBuffer, Symbol.species);
  const origTaSpecies = Object.getOwnPropertyDescriptor(Uint8Array, Symbol.species);
  let speciesHits = 0;
  try {{
    Object.defineProperty(ArrayBuffer, Symbol.species, {{
      configurable: true,
      value() {{
        speciesHits++;
        return new ArrayBuffer(10 * 1024 * 1024);
      }},
    }});
    Object.defineProperty(Uint8Array, Symbol.species, {{
      configurable: true,
      value() {{
        speciesHits++;
        return new Uint8Array(10 * 1024 * 1024);
      }},
    }});
    const copied = rpc.exports.okBytes();
    if (copied.byteLength !== 3 || new Uint8Array(copied)[0] !== 3) {{
      throw new Error('species-safe RPC byte copy failed');
    }}
  }} finally {{
    if (origAbSpecies) Object.defineProperty(ArrayBuffer, Symbol.species, origAbSpecies);
    else delete ArrayBuffer[Symbol.species];
    if (origTaSpecies) Object.defineProperty(Uint8Array, Symbol.species, origTaSpecies);
    else delete Uint8Array[Symbol.species];
  }}
  if (speciesHits !== 0) throw new Error('RPC byte copy invoked Symbol.species');
  passed++;

  __emit(JSON.stringify({{ ok: true, passed }}));
}})().catch(err => {{
  __emit(JSON.stringify({{ ok: false, error: String(err && err.stack ? err.stack : err) }}));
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
    assert!(sentinel.get("passed").and_then(Value::as_u64).unwrap_or(0) >= 8);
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
rpc.exports.small = function() { return omsResult.object().set("ok", 7); };
rpc.exports.huge = function() { return "H".repeat(100000); };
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
    ok_eval = agent.exports_sync.evaluate(
        "omsResult.object().set('ok', 123).set('label', 'frida-qjs')",
        1024,
    )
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
rpc.exports.okVal = function() { return omsResult.object().set('ok', true); };
rpc.exports.hugeStr = function() { return 'R'.repeat(100000); };
rpc.exports.hugeAsync = function() { return omsResult.resolve('Q'.repeat(100000)); };
rpc.exports.hugeBuf = function() { return new Uint8Array(10 * 1024 * 1024); };
rpc.exports.lazyGetter = function() { return { get boom() { return 'G'.repeat(100000); } }; };
rpc.exports.lateAdded = function() { return 'L'.repeat(100000); };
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
