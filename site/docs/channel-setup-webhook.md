---
id: channel-setup-webhook
title: Generic Webhook Channel
sidebar_position: 10
---

The `webhook` channel connects MicroClaw to any chat platform through a small
bridge you run. The bridge talks to the platform; it talks to MicroClaw with
two plain HTTP calls:

- **inbound**: the bridge `POST`s each user message to MicroClaw
- **outbound**: MicroClaw `POST`s each reply to the bridge (or runs a command)

A message from this channel goes through the same pipeline as Telegram or
Slack: duplicate drop, slash commands, group mention gating, the agent run,
the delivery outbox. What the channel cannot do (edit a message, buttons,
sending files) is listed in the
[capability matrix](./generated-channel-capabilities). An approval prompt is
a text message here; the user answers `1` (approve once), `2` (always for
this chat) or `3` (deny).

It replaces the DingTalk, QQ, WhatsApp, Signal, Nostr and Email channels
removed in 1.0.0, the Weixin and IRC channels removed in 1.1.1, and the
Feishu / Lark channel removed in 1.8.0. See
[Migrating from the removed channels](#migrating-from-the-removed-channels).

## Configuration

```yaml
channels:
  web:
    enabled: true          # the inbound route is served by the web server
  webhook:
    accounts:
      dingtalk:            # account name: letters, digits, '-' and '_'
        token: "a-long-random-secret"              # required
        outbound_url: "http://127.0.0.1:9000/out"  # replies are POSTed here
        # outbound_token: "..."        # sent as Authorization: Bearer on outbound POSTs
        # allowed_senders: ["u1", "u2"] # optional sender allow-list
        # max_text_len: 2000           # split replies into parts of at most this many bytes
        # bot_username: "claw"
        # model: "..."
      signal:
        token: "another-secret"
        # Instead of a URL: a command. A list is executed directly, a string
        # is run with `sh -c`.
        outbound_command: ["/usr/local/bin/send-signal"]
```

Each account is its own channel, named `webhook.<account>`, with its own
chats and sessions. An account needs a `token` and exactly one of
`outbound_url` / `outbound_command`; MicroClaw refuses to start otherwise.
`channels.web` must be enabled too, because the web server serves the inbound
route. `enabled: false` on an account switches that account off.

## Inbound

```
POST /api/v1/channels/webhook/<account>/messages
Authorization: Bearer <token>
Content-Type: application/json
```

The token may also be sent as `X-Webhook-Token: <token>`.

```json
{
  "chat_id": "room-42",
  "chat_type": "group",
  "sender_id": "u1",
  "sender_name": "Alice",
  "message_id": "msg-1001",
  "timestamp": "2026-11-29T10:00:00Z",
  "text": "@claw what is on the agenda?",
  "addressed": true
}
```

| Field | Required | Meaning |
|---|---|---|
| `chat_id` | yes | The platform's chat id. Replies are addressed to it. |
| `chat_type` | no | `private` (default) or `group`. |
| `chat_title` | no | Shown in the session list. |
| `sender_id` | yes | The platform's user id. Checked against `allowed_senders`. |
| `sender_name` | no | Display name. Defaults to `sender_id`. |
| `message_id` | recommended | The platform's message id. A repeat within ten minutes, or one already stored, is dropped. Without it there is no duplicate protection. |
| `timestamp` | recommended | RFC 3339 string or epoch milliseconds. Messages older than the Server's start are dropped. |
| `text` | yes, unless there is an attachment | The message text. A text starting with `/` is a slash command. |
| `addressed` | no | Group chats: `true` when the bot was mentioned or replied to. Unaddressed group messages are stored for context and not answered. Private chats are always addressed. |
| `thread_id` | no | Echoed back on outbound calls. |
| `reply_to` | no | `{ "author": "...", "text": "..." }`: the message this one replies to. It is forwarded to the agent as quoted context. |
| `attachments` | no | List of `{ "type": "image" \| "file", "name": "...", "mime_type": "...", "data_base64": "..." }`. Images are shown to the model; files are saved under the working directory for the agent's tools. Size limit: `max_document_size_mb`. |

Responses:

| Status | Body | When |
|---|---|---|
| `202` | `{"status":"accepted"}` | The message was accepted. The turn runs in the background; the reply arrives on the outbound side. A duplicate also gets `202` and is dropped. |
| `400` | `{"error":"invalid_body","message":"..."}` | Malformed JSON, a missing field, a bad attachment. |
| `401` | `{"error":"unauthorized",...}` | Missing or wrong token, or an unknown account. |
| `403` | `{"error":"sender_not_allowed",...}` | `sender_id` is not in `allowed_senders`. |

## Outbound

### URL

MicroClaw sends one `POST` per message, with `Authorization: Bearer
<outbound_token>` when `outbound_token` is set:

```json
{
  "account": "dingtalk",
  "chat_id": "room-42",
  "text": "The agenda has three items…",
  "idempotency_key": "6f1c…:1",
  "thread_id": "t9",
  "reply_to_message_id": "msg-1001"
}
```

`thread_id` and `reply_to_message_id` are present only when known. Any `2xx`
means delivered. Anything else, or no answer within 60 seconds, is a failure:
the reply is queued in the delivery outbox and retried with backoff. Outbox
retries of one part reuse one `idempotency_key`, so the bridge can drop
repeats.

### Command

With `outbound_command`, MicroClaw runs the command once per message. The
message is passed in the environment and, as the same JSON body as above, on
stdin. It is never placed on the command line, so no quoting is needed.

| Variable | Value |
|---|---|
| `MICROCLAW_WEBHOOK_ACCOUNT` | account name |
| `MICROCLAW_WEBHOOK_CHAT_ID` | `chat_id` |
| `MICROCLAW_WEBHOOK_TEXT` | the message text |
| `MICROCLAW_WEBHOOK_IDEMPOTENCY_KEY` | idempotency key |
| `MICROCLAW_WEBHOOK_THREAD_ID` | thread id, or empty |
| `MICROCLAW_WEBHOOK_REPLY_TO_MESSAGE_ID` | message being answered, or empty |

Exit status 0 means delivered. A non-zero exit or a run longer than 60
seconds is a failure and goes to the outbox like a failed `POST`.

A list (`["/usr/local/bin/send", "--json"]`) is executed directly without a
shell. A string (`"signal-cli send -m \"$MICROCLAW_WEBHOOK_TEXT\" \"$MICROCLAW_WEBHOOK_CHAT_ID\""`)
is run with `sh -c`, as the removed channels did; always quote the variables.

## Example bridge

A complete bridge in 30 lines of Python (standard library only). It receives
platform messages on `/platform`, forwards them to MicroClaw, and prints the
replies MicroClaw sends to `/out`. Replace the two marked lines with your
platform's API.

```python
import json, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

MICROCLAW = "http://127.0.0.1:10961/api/v1/channels/webhook/demo/messages"
TOKEN = "a-long-random-secret"

class Bridge(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/out":  # reply from MicroClaw
            print("to", body["chat_id"], ":", body["text"])  # <- call your platform's send API
        elif self.path == "/platform":  # message from your platform
            msg = {  # <- map your platform's payload to these fields
                "chat_id": body["chat"],
                "sender_id": body["user"],
                "message_id": body["id"],
                "text": body["text"],
            }
            req = urllib.request.Request(
                MICROCLAW,
                data=json.dumps(msg).encode(),
                headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
            )
            urllib.request.urlopen(req).read()
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", 9000), Bridge).serve_forever()
```

Matching config: account `demo`, `token: "a-long-random-secret"`,
`outbound_url: "http://127.0.0.1:9000/out"`. Try it:

```bash
curl -X POST http://127.0.0.1:9000/platform \
  -d '{"chat":"c1","user":"u1","id":"m1","text":"hello"}'
```

## Security

- The token is required and compared in constant time. Use a long random
  value and a different one per account.
- The inbound route is on the web server's address (`web_host`, default
  `127.0.0.1`). To reach it from another machine, put it behind TLS.
- Use `allowed_senders` when only known users should reach the agent.
- An unknown account and a wrong token get the same `401`.

## Migrating from the removed channels

MicroClaw 1.0.0 removes the `dingtalk`, `qq`, `whatsapp`, `signal`, `nostr`,
`email` and `imessage` channels. Six of them were copies of one template: an
inbound webhook and an outbound URL or shell command. They did not talk to
the platform themselves, so you were already running a bridge.

MicroClaw 1.1.1 removes the `weixin` and `irc` channels. Weixin's iLink bot
API is closed and could not be tested automatically; IRC had no users. Both
did talk to the platform themselves, so the bridge is new work: a small
program that connects to Weixin or to your IRC server and speaks the two
HTTP calls above.

MicroClaw 1.8.0 removes the `feishu` channel (Feishu / Lark). Nobody on the project could test it against a live tenant any more, and an adapter that is not tested breaks without anyone noticing.
The bridge is new work here too: a small program that receives Feishu events
(`im.message.receive_v1`), calls the inbound endpoint above, and sends each
reply with the Feishu Open API. A reply is one text message, so approval
prompts are text (reply `1` / `2` / `3`) and there are no progress edits,
pinned messages, reactions or files.

A config file that still has one of these sections fails at load with a
message that points here, and `microclaw upgrade --dry-run` prints the
`channels.webhook.accounts.<name>` block that replaces it, filled in from
your settings (secrets are referred to by their old key, never printed).

To migrate:

1. Move the section to `channels.webhook.accounts.<name>` and rename the keys:

   | Removed channel | Old keys | New keys |
   |---|---|---|
   | `dingtalk` | `robot_webhook_url`, `webhook_token` | A bridge that calls the robot webhook; `outbound_url`, `token` |
   | `qq`, `signal` | `send_command`, `webhook_token` | `outbound_command`, `token` |
   | `nostr` | `publish_command`, `webhook_token` | `outbound_command`, `token` |
   | `email` | `sendmail_path`, `from_address`, `webhook_token` | `outbound_command` (a script that calls `sendmail`), `token` |
   | `whatsapp` | `access_token`, `phone_number_id`, `webhook_verify_token` | A bridge that calls the WhatsApp Cloud API; `outbound_url`, `token` |
   | `imessage` | `service` | No replacement in the Server. An `outbound_command` that calls `osascript` works on macOS if you also feed inbound messages yourself. |
   | `weixin` (1.1.1) | `webhook_token`, `allowed_user_ids`, `accounts.<id>`, `base_url`, `cdn_base_url` | A bridge that logs in to the Weixin iLink bot API, long-polls for messages and sends replies; `outbound_url`, `token`, `allowed_senders`. Each Weixin account becomes a webhook account `weixin-<id>`. |
   | `irc` (1.1.1) | `server`, `port`, `nick`, `channels`, `password`, `tls`, `mention_required`, `experimental` | An IRC bot that joins your channels and relays lines both ways; `outbound_url`, `token`. Mention filtering moves into the bridge; `experimental` goes away. |
   | `feishu` (1.8.0) | `app_id`, `app_secret`, `domain`, `connection_mode`, `allowed_chats`, `webhook_path`, `verification_token`, `encrypt_key`, `topic_mode`, `ack_reaction`, `accounts.<id>` | A bridge that signs in with your app id and secret, receives Feishu events and sends replies with the Open API; `outbound_url`, `token`. Chat filtering (`allowed_chats`) moves into the bridge. |

2. Point the bridge's inbound call at
   `/api/v1/channels/webhook/<name>/messages` and send the documented body.
   The old per-channel paths (`/qq/events`, `/signal/messages`, …) and
   header names (`x-signal-webhook-token`, …) are gone. The token is now
   required.
3. In commands, rename the variables: `MICROCLAW_SIGNAL_TARGET` /
   `MICROCLAW_SIGNAL_TEXT` (and the `QQ`, `NOSTR` equivalents) become
   `MICROCLAW_WEBHOOK_CHAT_ID` / `MICROCLAW_WEBHOOK_TEXT`.
4. Existing chats of a removed channel stay in the database for history, but
   the new account starts new chats: the channel name changed from
   `dingtalk` to `webhook.dingtalk`.

## What is not covered by tests against a real platform

The channel itself is exercised end to end in the test suite and against a
local listener. Whatever your bridge does on the platform side is yours to
test.
