#!/usr/bin/env python3
"""OMS Frida worker.

Hosts Frida sessions over newline-delimited JSON on stdio:

  host -> worker   {"id": "<str>", "op": "<name>", ...args}
  worker -> host   {"id": "<str>", "ok": true, "result": <json>}
                   {"id": "<str>", "ok": false, "error": "..."}
  worker -> host   {"event": "message", "record": {...}}
  worker -> host   {"event": "spawn_prepared", "requestId": "<str>", "device": "<str>", "program": "<str>", "spawnToken": "<str>", "preSpawnPids": [...], "preSpawnTruncated": false}
  worker -> host   {"event": "spawn_invoking", "requestId": "<str>", "device": "<str>", "spawnToken": "<str>"}
  worker -> host   {"event": "spawn_aborted", "requestId": "<str>", "phase": "<str>"}
  worker -> host   {"event": "spawn_created", "requestId": "<str>", "device": "<str>", "pid": 123, ...}
  worker -> host   {"event": "spawn_cleaned", "requestId": "<str>", "pid": 123}
"""

from __future__ import annotations

import atexit
import base64
import json
import os
import queue
import secrets
import select
import signal
import sys
import threading
import time
from collections import OrderedDict, deque
from typing import Any

import frida

PROTOCOL_VERSION = 1
PINNED_FRIDA_DEPENDENCY = "frida==17.17.0"
PINNED_FRIDA_VERSION = "17.17.0"
HARD_MAX_BUFFERED_MESSAGES = 4096
HARD_MAX_BUFFERED_EVENT_BYTES = 2 * 1024 * 1024
HARD_MAX_SINGLE_MESSAGE_BYTES = 64 * 1024
HARD_MAX_MESSAGE_DATA_BYTES = 32 * 1024
HARD_MAX_OUTPUT_CHUNK_BYTES = 16 * 1024
HARD_MAX_FRAME_BYTES = 4 * 1024 * 1024
HARD_MAX_READ_BYTES = 1024 * 1024
HARD_MAX_SCAN_BYTES = 16 * 1024 * 1024
HARD_MAX_WRITE_BYTES = 256 * 1024
HARD_MAX_SCRIPT_SOURCE_BYTES = 512 * 1024
HARD_MAX_RPC_RESULT_BYTES = 64 * 1024
HARD_MAX_RESULT_DEPTH = 32
HARD_MAX_RESULT_NODES = 4096
HARD_MAX_LIST_LIMIT = 4096
HARD_MAX_CALL_ARGS = 32
HARD_MAX_CALL_ARGS_BYTES = 64 * 1024
HARD_MAX_CALL_ARG_DEPTH = 16
HARD_MAX_ERROR_BYTES = 4096
HARD_MAX_DISPATCH_QUEUE = 64
HARD_MAX_DISPATCH_QUEUE_BYTES = 8 * 1024 * 1024
HARD_MAX_CANCELLED_REQUESTS = 256
HARD_MAX_PENDING_SPAWNS = 64
HARD_MAX_PRE_SPAWN_PIDS = 256
HARD_MAX_REQUEST_ID_BYTES = 128
HARD_MAX_RETAINED_SESSIONS = 128
HARD_MAX_CACHED_DEVICES = 32
SPAWN_TOKEN_ENV_VAR = "OMS_FRIDA_SPAWN_TOKEN"
SPAWN_COMMIT_TIMEOUT_SECS = 5.0


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        parsed = int(raw)
    except ValueError:
        return default
    return max(minimum, min(parsed, maximum))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes")


AGENT_SOURCE = r"""