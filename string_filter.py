import math
import os
import re
import json
import time
import threading

import idaapi
import idautils
import idc

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False

LLAMA_URL   = ""
LLAMA_MODEL = ""
BATCH_SIZE  = 100
OUT_NAME    = "real_strings.txt"

MIN_LEN         = 4
MAX_ENTROPY     = 5.5
MIN_ALPHA_RATIO = 0.35


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in freq.values())

def _check_heuristics(text: str) -> str:

    if len(text) < MIN_LEN:
        return f"FAIL:min_len({len(text)}<{MIN_LEN})"

    e = _entropy(text)
    if e > MAX_ENTROPY:
        return f"FAIL:entropy({e:.2f}>{MAX_ENTROPY})"

    alpha = sum(1 for c in text if c.isalpha())
    alpha_ratio = alpha / len(text)

    if alpha_ratio < MIN_ALPHA_RATIO:
        return f"FAIL:alpha({alpha_ratio:.2f})"

    return "PASS"


def _llama(prompt: str, timeout: int = 30) -> str | None:
    try:
        r = requests.post(
            LLAMA_URL,
            json={
                "messages": [{"role": "user", "content": prompt}],
                "chatOptions": {
                    "selectedModel": LLAMA_MODEL,
                    "systemPrompt": "",
                    "topK": 8,
                },
                "attachment": None,
            },
            stream=True,
            timeout=timeout,
        )
        if not r.ok:
            idaapi.msg(f"[string-filter] HTTP {r.status_code}\n")
            return None

        full = ""
        for line in r.iter_lines():
            if not line:
                continue
            line = line.decode("utf-8")
            if "<|stats|>" in line:
                full += line.split("<|stats|>")[0]
                break
            full += line + "\n"
        return full.strip()
    except Exception as e:
        idaapi.msg(f"[string-filter] Llama error: {e}\n")
        return None


def _classify_batch(strings: list[str]) -> list[str]:
    numbered = "\n".join(f"{i}: {s}" for i, s in enumerate(strings))
    prompt = f"""You are analyzing strings extracted from a game binary (Rainbow Six Siege, protected by UBX/Ubisoft DRM).

Classify each string as REAL or NOISE.

REAL = any of:
- Windows API function names (GetModuleHandleA, CertCloseStore)
- English words or sentences
- Developer strings, error messages, log strings
- Config keys, identifiers with real words
- Emoticons or chat fragments (;D, lol, etc)

NOISE = encrypted garbage:
- Random mixed uppercase/lowercase with symbols
- No recognizable words
- Looks like cipher output

Return ONLY a JSON array of indices that are REAL. Nothing else. No explanation.
Example: [0, 2, 4]

Strings:
{numbered}

REAL indices:"""

    result = _llama(prompt)
    if not result:
        return []

    start = result.find("[")
    end   = result.rfind("]") + 1
    if start == -1 or end == 0:
        return []

    try:
        indices = json.loads(result[start:end])
        return [
            strings[i]
            for i in indices
            if isinstance(i, int) and 0 <= i < len(strings)
        ]
    except Exception:
        return []


def _iter_strings():
    for s in idautils.Strings():
        try:
            raw = idc.get_strlit_contents(s.ea, s.length, s.strtype)
            if not raw:
                continue
            text = raw.decode("utf-8", errors="replace").strip()
            if text:
                yield s.ea, text
        except Exception:
            pass


def _collect_lines() -> list[str]:
    return [f"0x{ea:x} {text}" for ea, text in _iter_strings() if _check_heuristics(text).startswith("PASS")]


def _collect_lines_debug() -> list[str]:
    lines = []
    for ea, text in _iter_strings():
        verdict = _check_heuristics(text)
        if not verdict.startswith("PASS"):
            lines.append(f"0x{ea:x} [{verdict}] {text}")
    return lines


def _fmt_eta(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds/60:.1f}m"
    return f"{seconds/3600:.1f}h"


def _background_run(lines: list[str], out_path: str) -> None:
    total   = len(lines)
    batches = (total + BATCH_SIZE - 1) // BATCH_SIZE
    all_real: list[str] = []
    t_start = time.monotonic()

    for idx in range(0, total, BATCH_SIZE):
        batch     = lines[idx : idx + BATCH_SIZE]
        batch_num = idx // BATCH_SIZE + 1
        idaapi.msg(f"[string-filter] Batch {batch_num}/{batches} ({len(batch)} strings)...\n")
        real = _classify_batch(batch)
        all_real.extend(real)
        elapsed  = time.monotonic() - t_start
        done     = idx + len(batch)
        eta      = (elapsed / done) * (total - done) if done else 0
        idaapi.msg(f"[string-filter]   → {len(real)} real | {done}/{total} | ETA {_fmt_eta(eta)}\n")

    try:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"=== REAL STRINGS ({len(all_real)}) ===\n")
            f.writelines(s + "\n" for s in all_real)
        idaapi.msg(f"[string-filter] Done — {len(all_real)} real strings saved to: {out_path}\n")
    except OSError as e:
        idaapi.msg(f"[string-filter] Failed to write output: {e}\n")


class _Action(idaapi.action_handler_t):
    def update(self, ctx):
        return idaapi.AST_ENABLE_ALWAYS


class DebugDumpAction(_Action):
    def activate(self, ctx):
        idaapi.msg("[string-filter] DEBUG: collecting heuristic failures...\n")
        lines = _collect_lines_debug()
        out_path = os.path.join(os.getcwd(), "strings_debug.txt")
        try:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(f"=== HEURISTIC FAILURES ({len(lines)}) — 0xADDR [FAIL:reason] text ===\n")
                f.writelines(line + "\n" for line in lines)
            idaapi.msg(f"[string-filter] Debug dump saved to: {out_path}\n")
        except OSError as e:
            idaapi.msg(f"[string-filter] Failed to write debug dump: {e}\n")
        return 1


class RunFilterAction(_Action):
    def activate(self, ctx):
        idaapi.msg("[string-filter] Collecting strings...\n")
        lines = _collect_lines()
        idaapi.msg(f"[string-filter] {len(lines)} strings passed heuristics.\n")
        if not lines:
            idaapi.msg("[string-filter] Nothing to classify.\n")
            return 1
        out_path = os.path.join(os.getcwd(), OUT_NAME)
        threading.Thread(target=_background_run, args=(lines, out_path), daemon=True).start()
        return 1


class StringFilterPlugin(idaapi.plugin_t):
    flags         = idaapi.PLUGIN_FIX
    comment       = "Classify binary strings as REAL/NOISE via Llama API"
    help          = "Edit > Plugins > String Filter to classify | Debug Dump for heuristic audit"
    wanted_name   = "String Filter"
    wanted_hotkey = ""

    def init(self) -> int:
        if not _REQUESTS_OK:
            idaapi.msg("[string-filter] 'requests' not installed — pip install requests\n")
            return idaapi.PLUGIN_SKIP

        idaapi.register_action(idaapi.action_desc_t(
            "stringfilter:run",
            "String Filter: classify strings",
            RunFilterAction(),
            None,
        ))
        idaapi.register_action(idaapi.action_desc_t(
            "stringfilter:debug",
            "String Filter: debug heuristic dump",
            DebugDumpAction(),
            None,
        ))
        idaapi.attach_action_to_menu("Edit/Plugins/", "stringfilter:run", idaapi.SETMENU_APP)
        idaapi.attach_action_to_menu("Edit/Plugins/", "stringfilter:debug", idaapi.SETMENU_APP)

        idaapi.msg("[string-filter] Loaded — Edit > Plugins > String Filter.\n")
        return idaapi.PLUGIN_OK

    def run(self, arg: int) -> None:
        pass

    def term(self) -> None:
        idaapi.unregister_action("stringfilter:run")
        idaapi.unregister_action("stringfilter:debug")


def PLUGIN_ENTRY() -> idaapi.plugin_t:
    return StringFilterPlugin()
