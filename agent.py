"""Read-only Linux service triage."""
import argparse
from collections import Counter, deque
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
from shutil import which
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

SIGNALS = {
    "permission_denied": r"permission denied|access denied",
    "resource_exhaustion": r"no space left|out of memory|oom.kill",
    "timeout": r"timed out|timeout",
    "connection_failure": r"connection refused|connection reset",
    "configuration_error": r"invalid configuration|syntax error",
}


def read_command(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True,
                                errors="replace", timeout=10, env={**os.environ, "LC_ALL": "C"})
        diagnostics = result.stderr.lower()
        if any(message in diagnostics for message in (
            "permission denied", "insufficient permissions", "not seeing messages",
        )):
            return result.stdout, "access_limited" if result.stdout.strip() else "access_denied"
        if (result.returncode and args[:3] == ("sprite-env", "services", "get")
                and result.stdout.startswith("service not found:")):
            return "", "not_found"
        if "no journal files" in diagnostics:
            return result.stdout, "unavailable"
        return (result.stdout, "ok") if result.returncode == 0 else ("", "unavailable")
    except FileNotFoundError:
        return "", "tool_missing"
    except subprocess.TimeoutExpired:
        return "", "timeout"
    except OSError:
        return "", "unavailable"


def summarize(lines):
    priorities = Counter()
    signals = Counter()
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        priority = str(entry.get("PRIORITY"))
        priorities[priority if priority in "0 1 2 3 4 5 6 7".split() else "unknown"] += 1
        message = entry.get("MESSAGE")
        if isinstance(message, str):
            for label, pattern in SIGNALS.items():
                if re.search(pattern, message, re.IGNORECASE):
                    signals[label] += 1
    return {"entries": sum(priorities.values()), "priorities": priorities,
            "signals": signals}


def diagnose(unit):
    state, status = read_command(
        "systemctl", "show", "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,NRestarts,ExecMainCode",
        "--no-pager", "--", unit)
    logs, journal_status = read_command(
        "journalctl", "--no-pager", "--all", "--output=json",
        "--output-fields=MESSAGE,PRIORITY", "--since=-1h", "--lines=150", "--unit", unit)
    return {"service_query": status, "state": dict(
        line.split("=", 1) for line in state.splitlines() if "=" in line),
        "journal_query": journal_status, **summarize(logs.splitlines())}


SPRITE_LOGS = Path("/.sprite/logs/services")
SPRITE_STATE_FIELDS = ("status", "state", "pid", "exit_code", "last_exit_code",
                       "restart_count", "restarts", "running")
HYPOTHESES = {
    "permission_denied": ("The service may lack access to a required resource.",
                          "Check the service identity and the resource's permissions."),
    "resource_exhaustion": ("The service may have exhausted disk space or memory.",
                            "Check disk usage and memory pressure."),
    "timeout": ("An operation may be exceeding its time budget.",
                "Check dependency latency and the configured timeout."),
    "connection_failure": ("A dependency may be unreachable or refusing connections.",
                           "Check dependency health and the configured endpoint."),
    "configuration_error": ("The service may have rejected its configuration.",
                            "Check the configuration syntax and startup settings."),
}


def diagnose_sprite(name):
    output, status = read_command("sprite-env", "services", "get", name)
    state = {}
    if status == "ok":
        try:
            raw = json.loads(output)
            if not isinstance(raw, dict) or not isinstance(raw.get("state"), dict):
                raise ValueError("Expected a service state object")
            raw = raw["state"]
            for field in SPRITE_STATE_FIELDS:
                value = raw.get(field)
                if isinstance(value, (int, bool)) or (
                    isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_ -]{1,40}", value)
                ):
                    state[field] = value
        except ValueError:
            status = "unrecognized_output"

    entries = []
    journal_status = "ok"
    try:
        with (SPRITE_LOGS / f"{name}.log").open("rb") as log:
            log.seek(0, os.SEEK_END)
            offset = max(0, log.tell() - 256 * 1024)
            if offset:
                log.seek(offset - 1)
                starts_mid_line = log.read(1) != b"\n"
            else:
                starts_mid_line = False
                log.seek(0)
            lines = log.read(256 * 1024).decode(errors="replace").splitlines()
            for line in deque((line for line in lines[starts_mid_line:] if line.strip()),
                              maxlen=150):
                entries.append(json.dumps({"MESSAGE": line}))
    except FileNotFoundError:
        journal_status = "log_missing"
    except PermissionError:
        journal_status = "access_denied"
    except OSError:
        journal_status = "unavailable"

    return {"service_query": status, "state": state, "journal_query": journal_status,
            **summarize(entries)}


def local_findings(report):
    findings = [
        {"signal": signal, "count": count, "hypothesis": HYPOTHESES[signal][0],
         "next_check": HYPOTHESES[signal][1]}
        for signal, count in report["signals"].most_common()
    ]
    if findings:
        return findings
    state = report["state"]
    if state.get("status") == "failed" or state.get("ActiveState") == "failed":
        return [{"hypothesis": "The service exited or could not start. The sampled logs do not identify why.",
                 "next_check": "Review the exit status and startup logs around the failure."}]
    details_missing = report["service_query"] != "ok" or report["journal_query"] != "ok"
    return [{"hypothesis": "Available evidence is incomplete." if details_missing
             else "No known failure pattern was found in the sampled logs.",
             "next_check": "Verify service and log access, then repeat the check." if details_missing
             else "Review the service state and compare the incident time with the log window."}]


def format_text(report):
    lines = [f"Source: {report['source']}", f"Service query: {report['service_query']}",
             f"Journal query: {report['journal_query']} ({report['entries']} sampled entries)"]
    lines.extend(f"  {field}: {value}" for field, value in report["state"].items())
    for finding in report["findings"]:
        if "signal" in finding:
            lines.append(f"Signal: {finding['signal']} ({finding['count']})")
        lines.extend((f"Hypothesis: {finding['hypothesis']}",
                      f"Next check: {finding['next_check']}"))
    if "connector_query" in report:
        lines.append(f"Connector: {report['connector_query']}")
    if "analysis" in report:
        lines.append(f"Connector explanation: {report['analysis']}")
    return "\n".join(lines)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, *args, **kwargs):
        return None


ANALYST_INSTRUCTIONS = (
    "You are a read-only Linux incident analyst. Summarize observations, "
    "separate hypotheses from evidence, and suggest read-only checks. "
    "The source field identifies the collector, not the service name. "
    "For source sprite use sprite-env and Sprite logs, not systemctl or journalctl. "
    "If a change might help, describe it as a proposal requiring explicit "
    "operator approval. Never claim to have executed an action."
)


def explain(report, endpoint, model, *, gemini=False):
    url = urlsplit(endpoint)
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username
            or url.password or url.query or url.fragment):
        raise ValueError("Use the URL from the Sprites connector.")
    summary = json.dumps(report)
    if gemini:
        if (url.scheme != "https" or url.netloc != "api.sprites.dev"
                or not re.fullmatch(r"/v1/gateway/gemini/[A-Za-z0-9_-]+/?", url.path)
                or not re.fullmatch(r"gemini-[a-z0-9.-]+", model)):
            raise ValueError("Use the Gemini connector base URL and Gemini model ID.")
        endpoint = f"{endpoint.rstrip('/')}/v1beta/models/{model}:generateContent"
        payload = {
            "systemInstruction": {"parts": [{"text": ANALYST_INSTRUCTIONS}]},
            "contents": [{"parts": [{"text": summary}]}],
            "generationConfig": {"maxOutputTokens": 512},
        }
    else:
        if not url.path.endswith("/v1/chat/completions"):
            raise ValueError("Use the Chat Completions URL from the Sprites connector.")
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": ANALYST_INSTRUCTIONS},
                {"role": "user", "content": summary},
            ],
            "max_completion_tokens": int(os.environ.get("SPRITES_CONNECTOR_MAX_TOKENS", "400")),
        }
    request = Request(endpoint, data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        result = json.loads(response.read(256_000))
    if gemini:
        parts = result["candidates"][0]["content"]["parts"]
        content = "\n".join(part["text"] for part in parts
                            if isinstance(part, dict) and not part.get("thought")
                            and isinstance(part.get("text"), str))
    else:
        content = result["choices"][0]["message"]["content"]
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Empty connector response")
    return content


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit", nargs="?", help="One literal service name")
    parser.add_argument("--demo", action="store_true", help="Use synthetic incident data")
    parser.add_argument("--explain", action="store_true", help="Use the configured Sprites model connector")
    parser.add_argument("--source", choices=("auto", "sprite", "systemd"), default="auto")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args()
    if args.demo:
        if args.unit:
            parser.error("--demo and a unit cannot be combined")
        report = {"demo": True, "service_query": "ok", "journal_query": "ok",
                  "state": {"LoadState": "loaded", "ActiveState": "failed", "Result": "exit-code"},
                  **summarize(['{"PRIORITY":"3","MESSAGE":"Permission denied opening config"}'])}
        source = "demo"
    else:
        source = args.source
        if source == "auto":
            source = "sprite" if which("sprite-env") else "systemd"
        pattern = (r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}" if source == "sprite"
                   else r"[A-Za-z0-9_.:@-]{1,247}\.service")
        if not args.unit or not re.fullmatch(pattern, args.unit):
            parser.error(f"Specify one literal {source} service name")
        report = diagnose_sprite(args.unit) if source == "sprite" else diagnose(args.unit)

    report["source"] = source
    report["findings"] = local_findings(report)
    if args.explain:
        gemini_url = os.environ.get("GOOGLE_GEMINI_BASE_URL")
        endpoint = gemini_url or os.environ.get("SPRITES_CONNECTOR_CHAT_URL")
        model = os.environ.get("SPRITES_CONNECTOR_MODEL")
        if not endpoint or not model:
            report["connector_query"] = "missing_env"
        else:
            try:
                report["analysis"] = explain(report, endpoint, model, gemini=bool(gemini_url))
                report["connector_query"] = "ok"
            except HTTPError as error:
                report["connector_query"] = f"http_{error.code}"
                error.close()
            except (KeyError, IndexError, TypeError, ValueError, OSError, HTTPException):
                report["connector_query"] = "unavailable"
    failed = args.explain and report["connector_query"] != "ok"
    if failed:
        print("Connector analysis unavailable. Local diagnostics follow.", file=sys.stderr)
    print(format_text(report) if args.format == "text"
          else json.dumps(report, indent=2, ensure_ascii=True))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
