#!/usr/bin/env python3
"""A scripted ACP agent for tests. It speaks line-delimited JSON-RPC on
stdio and does what the prompt text tells it, one command per line:

  WRITE <path> <text>   write a file in the session directory; in mode
                        "default" it asks permission first (like Claude Code)
  SLEEP <seconds>       wait; a session/cancel ends the turn as "cancelled"
  SAY <text>            add text to the reply

Sessions start in mode "auto" (writes are not asked about), as the Claude
Code adapter does. FAKE_ACP_LOG=<file> appends one line per request.
"""
import json
import os
import queue
import sys
import threading
import time

inbox = queue.Queue()
responses = {}
cancelled = threading.Event()
state = {"mode": "auto", "cwd": os.getcwd(), "resumed": False, "next_id": 1000}
write_lock = threading.Lock()


def log(line):
    path = os.environ.get("FAKE_ACP_LOG")
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")


def send(obj):
    with write_lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def reader():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "method" not in msg:
            responses[msg.get("id")] = msg
        elif msg["method"] == "session/cancel":
            log("cancel")
            cancelled.set()
        else:
            inbox.put(msg)
    inbox.put(None)


def ask_client(method, params):
    state["next_id"] += 1
    rid = state["next_id"]
    send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    while rid not in responses:
        time.sleep(0.01)
    return responses.pop(rid)


def update(session_id, payload):
    send({"jsonrpc": "2.0", "method": "session/update",
          "params": {"sessionId": session_id, "update": payload}})


MODES = [{"id": "default", "name": "Manual"}, {"id": "auto", "name": "Auto"},
         {"id": "plan", "name": "Plan"}]


def modes():
    return {"currentModeId": state["mode"], "availableModes": MODES}


def run_prompt(session_id, text):
    said = []
    for n, line in enumerate(text.splitlines()):
        parts = line.strip().split(" ", 2)
        cmd = parts[0]
        if cmd == "WRITE" and len(parts) == 3:
            path, content = parts[1], parts[2]
            call_id = "call-%d" % n
            update(session_id, {"sessionUpdate": "tool_call", "toolCallId": call_id,
                                "title": "Write " + path, "kind": "edit", "status": "pending"})
            allowed = True
            if state["mode"] != "auto":
                answer = ask_client("session/request_permission", {
                    "sessionId": session_id,
                    "toolCall": {"toolCallId": call_id, "title": "Write " + path},
                    "options": [
                        {"optionId": "allow", "name": "Allow", "kind": "allow_once"},
                        {"optionId": "reject", "name": "Reject", "kind": "reject_once"},
                    ],
                })
                outcome = answer.get("result", {}).get("outcome", {})
                allowed = outcome.get("optionId") == "allow"
            if allowed:
                full = os.path.join(state["cwd"], path)
                os.makedirs(os.path.dirname(full) or ".", exist_ok=True)
                with open(full, "w") as f:
                    f.write(content + "\n")
                said.append("wrote " + path)
            else:
                said.append("refused " + path)
        elif cmd == "SLEEP" and len(parts) >= 2:
            end = time.time() + float(parts[1])
            while time.time() < end:
                if cancelled.is_set():
                    return "cancelled", said
                time.sleep(0.05)
        elif cmd == "SAY" and len(parts) >= 2:
            said.append(line.strip()[4:])
    return "end_turn", said


def main():
    threading.Thread(target=reader, daemon=True).start()
    while True:
        msg = inbox.get()
        if msg is None:
            return
        method, params, rid = msg["method"], msg.get("params", {}), msg.get("id")
        log(method + " " + json.dumps(params)[:300])
        if method == "initialize":
            result = {"protocolVersion": 1, "agentCapabilities": {
                "loadSession": True, "sessionCapabilities": {"resume": {}}}}
        elif method == "session/new":
            state["cwd"] = params.get("cwd", state["cwd"])
            result = {"sessionId": "fake-session-1", "modes": modes()}
        elif method == "session/resume":
            state["cwd"] = params.get("cwd", state["cwd"])
            state["resumed"] = True
            result = {"modes": modes()}
        elif method == "session/set_mode":
            state["mode"] = params.get("modeId", state["mode"])
            result = {}
        elif method == "session/prompt":
            cancelled.clear()
            session_id = params["sessionId"]
            text = "\n".join(b.get("text", "") for b in params.get("prompt", []))
            stop, said = run_prompt(session_id, text)
            reply = "mode=%s resumed=%s %s" % (
                state["mode"], str(state["resumed"]).lower(), "; ".join(said))
            update(session_id, {"sessionUpdate": "agent_message_chunk",
                                "content": {"type": "text", "text": reply + "\n"}})
            result = {"stopReason": stop, "usage": {
                "totalTokens": 1500, "inputTokens": 1000, "outputTokens": 500}}
        else:
            send({"jsonrpc": "2.0", "id": rid,
                  "error": {"code": -32601, "message": "unknown " + method}})
            continue
        if rid is not None:
            send({"jsonrpc": "2.0", "id": rid, "result": result})


if __name__ == "__main__":
    main()
