# Unlinkable inference

[![proofs](https://github.com/Obscurify-ai/unlinkable-inference/actions/workflows/proofs.yml/badge.svg)](https://github.com/Obscurify-ai/unlinkable-inference/actions/workflows/proofs.yml) **All 16 rules [machine-checked](#proved-not-just-tested)**

Use AI models without the server being able to tell which account or payment
a chat came from, or which other chats it goes with. The server still reads
the prompt (unless you pick an encrypted TEE model: [Encrypted mode](#encrypted-mode-tee-models)),
and sees your IP address unless you hide it with Tor or a VPN.
[THREAT_MODEL.md](THREAT_MODEL.md) says exactly what is and is not protected;
[SPEC.md](SPEC.md) has the wire format.

## Proved, not just tested

Every promise below is checked by a machine on every push, not just by tests.
The full wording, the conditions and what the proofs leave out are in
**[spec/RULES.md](spec/RULES.md)**.

| | The promise | Proved with |
|---|---|---|
| P1 | The server can't tell which account paid for a chat | [ProVerif](spec/protocol/p1_payment.pv) |
| P2 | The server can't tell which chats go together | [ProVerif](spec/protocol/p2_change.pv) |
| P3 | A pass shows a label and month, never an account | [ProVerif](spec/protocol/p3_pass.pv) |
| P4 | Signing in gives nothing away | [ProVerif](spec/protocol/p0_seed.pv) |
| P5 | Storage only ever gets hashes, never a secret, voucher or pass | Rust's type checker ([stored.rs](lib/src/server/stored.rs)) |
| M1 | No money is made or lost | [TLA+](spec/ledger/Ledger.tla) |
| M2 | You never pay more than your requests cost | [TLA+](spec/ledger/Ledger.tla) |
| M3 | A voucher is spent once, and only one the server signed | [TLA+](spec/ledger/Ledger.tla) |
| M4 | An account never goes below zero | [TLA+](spec/ledger/Ledger.tla) |
| M5 | A lost answer never loses money | [TLA+](spec/ledger/Ledger.tla) |
| M6 | Promotional credit never turns into paid money | [TLA+](spec/ledger/Ledger.tla) |
| M7 | Any amount splits into vouchers worth exactly that | every case in range ([exhaustive run](lib/examples/exhaustive_proofs.rs)) |
| M8 | The change always fits | every case in range ([exhaustive run](lib/examples/exhaustive_proofs.rs)) |
| M9 | Change is exactly what the session holds | every case in range ([exhaustive run](lib/examples/exhaustive_proofs.rs)) |
| M10 | Rounding favours you, by under 1/1000 of a cent | [Kani](lib/src/proofs.rs) |
| M11 | Withdrawals come in fixed sizes | [Kani](lib/src/proofs.rs) |

ProVerif proves the privacy rules against a server that can try anything;
TLA+ checks every order the money events can happen in (437,085 states); Kani,
exhaustive runs and the type checker prove properties of the code itself.
`spec/mutants.py` then breaks the design and the code 29 ways on purpose, and
every proof catches its break, so none of them passes by proving nothing.
Run it all yourself with `python3 spec/check.py`; [spec/README.md](spec/README.md)
says how to install the tools. The rules can only change when the maintainer
approves them ([spec/APPROVED](spec/APPROVED)).

How it works, in one paragraph: your device holds a wallet of blind-signed
vouchers (Chaumian e-cash: David Chaum's blind signatures, 1982). Each conversation opens a session paid with a few of them and uses a
random session secret instead of an API key. When the conversation goes quiet
the session closes and the change comes back as fresh vouchers the server has
never seen. Everything is derived from the account code (20 characters,
96 bits; older accounts have a 16-digit number), so a device that
forgets it all gets the money back at the next sign-in. Nothing depends on a
third party.

![How unlinkable inference works](https://raw.githubusercontent.com/Obscurify-ai/unlinkable-inference/main/docs/how-it-works.svg)

## Use it in an app

The client logic is one Rust crate, `unlinkable-inference`; browsers get the same
code as WebAssembly in the npm package `unlinkable-inference`.

**Rust** (`cargo add unlinkable-inference`):

```rust
use unlinkable_inference::{manager::Manager, seed::account_keys};

let keys = account_keys(&code)?;              // account code or 16 digits; slow on purpose, ~1 s
// new accounts: seed::new_account_code(), made on the device
// sign in with keys.login_key; keep keys.seed on the device
let mut m = Manager::connect(server, keys.seed, saved.as_deref()).await?;
m.api_key = Some(api_key);                     // used only to top the wallet up
m.start().await?;                              // brings back what a lost device left
let secret = m.session(&conversation_id).await?; // send as Authorization: Bearer
save(m.state());                               // after every call
// 402: m.ran_out(&secret, attempt), retry. 401: m.expired(&secret), new session.
// Every 30 s: m.tick().await (closes quiet sessions for their change, asks the account at random times).
// With policy.fund_now = false, Err(Refilling): hold the request until m.refilling() is None, then retry.
// A payment or plan change in the app: m.money_added().await.
```

**Browser** (`npm install unlinkable-inference`):

```js
import * as sessions from 'unlinkable-inference';

const { loginKey, seed } = await sessions.keys(number); // sign in with loginKey
const u = await sessions.connect({ seed, apiKey });     // wallet kept in localStorage
const res = await u.fetch('/v1/chat/completions', { method: 'POST', headers, body },
  { chat: conversationId, onWait: (at) => showRefilling(at) }); // onWait(null): it goes on
```

`u.fetch` sends the conversation's session secret with `credentials: 'omit'`,
so no cookie goes with it, and tops the session up when it runs out.

## Packages

| Package | What | Licence |
|---|---|---|
| [`unlinkable-inference`](lib) (crate) | The library. Client: blind vouchers, wallet, sessions, key pinning, recovery from the account code or number, `Manager` for apps. With the `server` feature: the session endpoints and voucher checks (axum) over your storage. | MIT or Apache-2.0 |
| `unlinkable-inference` (npm) | The same client compiled to WebAssembly for web pages ([`wasm`](wasm), `wasm/build.sh`) | MIT or Apache-2.0 |
| [`unlinkable-inference-cli`](cli) (crate) | `unlinkable-inference`: local OpenAI/Anthropic proxy, MCP server, wallet CLI, `verify` | GPL-3.0-or-later |

[`reference-server`](reference-server) is not published: the server feature over
in-memory storage with an echo model, play money and a full database dump, for
the tests and for checking what a server learns.

## Use it with any agent

```sh
cargo install unlinkable-inference-cli   # or, from this repo: cargo install --path cli
```

**As an MCP server** (Claude Code, Codex, anything with MCP): the agent starts
the proxy and stops it when it exits, closing its sessions. The server entry
has no tools:

```json
{"mcpServers": {"unlinkable-inference": {"command": "unlinkable-inference", "args": ["mcp"],
  "env": {"OBSCURIFY_API_KEY": "sk-obs1_…"}}}}
```

Claude Code then keeps talking to the server directly; only the key changes,
to a session secret from the proxy. In `.claude/settings.json`:

```json
{"apiKeyHelper": "unlinkable-inference key",
 "env": {"ANTHROPIC_BASE_URL": "https://obscurify.ai"}}
```

One session lasts until Claude Code goes quiet for 5 minutes; the proxy tops
it up as it runs low. Claude Code then sends its own requests, with the fixed
device id it puts in them; to keep that id on your machine, set
`ANTHROPIC_BASE_URL` to the proxy instead (below), which drops it. Codex has no key helper, so it goes through the proxy
instead, as a provider in `~/.codex/config.toml`:

```toml
[model_providers.obscurify-private]
name = "Obscurify (private)"
base_url = "http://127.0.0.1:8899/v1"
env_key = "OBSCURIFY_API_KEY"
```

and a profile next to it, `~/.codex/private.config.toml` (Codex 0.169+; `codex --profile private`):

```toml
model_provider = "obscurify-private"
model = "deepseek/deepseek-v4.1-flash"
```

Step-by-step for every client: https://obscurify.ai/tutorials/private_sessions

**pi**: copy `integrations/pi/unlinkable-inference.ts` to `~/.pi/agent/extensions/`. It
starts the proxy when needed and adds an `obscurify-private` provider with the
same models as your `obscurify` one; the normal provider stays.

**On its own**: `unlinkable-inference serve` (http://127.0.0.1:8899), then use your
usual key and change only the base URL, e.g. Claude Code:

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8899 ANTHROPIC_AUTH_TOKEN=sk-obs1_… \
ANTHROPIC_MODEL=deepseek/deepseek-v4.1-flash claude
```

OpenAI SDKs and curl: base URL `http://127.0.0.1:8899/v1`, your usual key.
The proxy uses that key for one thing: keeping the wallet (and this month's
passes, where the server gives the account any) topped up in the background, at random times,
so a request rarely needs the account. When one does, it is topped up at once (the two requests
are then seconds apart: see THREAT_MODEL.md, Timing). Keep enough in the wallet (`--keep`,
default $2) for the replies you expect, and start the proxy with the key (`OBSCURIFY_API_KEY`) so
it fills the wallet when it starts.
Chats go out with a session secret instead and are charged exactly their tokens, down to 0.001¢.

`http://127.0.0.1:8899/_unlinkable` shows what the server received for each
request. To hide your IP address too, run the proxy behind Tor or a VPN
(`HTTPS_PROXY` / `ALL_PROXY` are honoured).

## Encrypted mode (TEE models)

Models listed with `"e2ee": true` in `/v1/models` (`tee/…`) run behind a gateway in an Intel
TDX enclave. Name one and the proxy never forwards your request as it came. For each request it

1. asks the gateway for an attestation bound to a fresh nonce and checks it on this machine
   ([`obscurify-tee-verify`](https://github.com/Obscurify-ai/tee-verify): nonce binding,
   Intel's DCAP chain, the measured gateway code, its release on Base). Nothing is sent unless
   every check passes (the release lookup may be unchecked, e.g. with `--tee-base-rpc off`);
2. writes the tool list, the model's earlier calls and their results into the message text
   (one random tag per conversation, so text quoted from a file can't become a call), since an
   encrypted request carries only `{role, content}` messages;
3. encrypts every message to the attested key with a fresh key pair (secp256k1 ECDH,
   HKDF-SHA256, AES-256-GCM), refuses to send any body that isn't wholly sealed, and sends it
   with the conversation's session secret;
4. decrypts the reply as it streams and hands the agent ordinary tool calls: OpenAI
   `tool_calls` (`finish_reason: tool_calls`), or Anthropic `tool_use` blocks with
   `input_json_delta` (`stop_reason: tool_use`), streamed or whole;
5. fetches the reply's signed receipt and checks it against the exact bytes sent and received.
   A receipt that fails a check stops encrypted mode until the proxy restarts; one that can't
   be fetched or checked (the network, Intel's collateral) is counted unchecked.

| | Obscurify's server sees |
|---|---|
| Prompts, replies, system prompt, tool definitions, tool calls and results | no (encrypted to the enclave) |
| Which account the session belongs to | no (a session secret, as for every chat here) |
| The model, the number of messages and their roles, encrypted sizes, the output limit, timing, token counts | yes |
| Your IP address | unless you hide it |

Tools run on your machine, outside the enclave, as they always do; the enclave only runs the
model gateway, and the model's host runs in a TEE too (the gateway checks its attestation
before forwarding, and the receipt records it). The account key goes with no attestation,
chat or receipt request. Agents need no change: Claude Code, OpenCode, pi and anything that
speaks OpenAI chat completions or Anthropic Messages with tools.

```sh
M=tee/gemma-4-31b-it
ANTHROPIC_BASE_URL=http://127.0.0.1:8899 ANTHROPIC_AUTH_TOKEN=sk-obs1_… ANTHROPIC_MODEL=$M \
ANTHROPIC_DEFAULT_HAIKU_MODEL=$M ANTHROPIC_DEFAULT_SONNET_MODEL=$M ANTHROPIC_DEFAULT_OPUS_MODEL=$M \
CLAUDE_CODE_SUBAGENT_MODEL=$M claude
```

Set every one of those: Claude Code sends its background requests (titles, summaries) to the
small model, and a request naming an ordinary model goes out the ordinary way, readable by the
server. Encrypted mode needs the proxy as the base URL: with the `apiKeyHelper` setup above,
Claude Code talks to the server directly and nothing is encrypted.

How reliably tools get called depends on how well the model follows the text format: one that
falls back on its own format gets an `invalid_tool_call` whose result tells it the right tag,
and usually gets it right the next turn, but some (small ones especially) also announce a step
and stop. In our runs of Claude Code, `tee/gemma-4-31b-it` called its tools right every time;
`tee/glm-5.3-flash` finished the task about half the time. Try a few with your agent. A `tee/`
id the server doesn't list is refused rather than sent readable.

Limits: text only (images and files are refused); `/v1/chat/completions` and `/v1/messages`
only (`/v1/responses`, and so Codex, which now speaks only that, is refused for TEE models
rather than sent in plain text); `/v1/messages/count_tokens` is answered on this machine with
an estimate. A private session must state its output limit in the sealed body: the client's
`max_tokens`, 8192 if it sends none, at most 32000 (less on pricey models: the server's answer
says how much, and the proxy asks again with that). Thinking reaches OpenAI clients as
`reasoning_content`; Anthropic clients get pings while the model thinks, not the thinking.
The checks fetch Intel's collateral through the server's PCCS relay (`/tee/pccs`) and look the
release up on a Base RPC (`--tee-base-rpc`, default `https://mainnet.base.org`): those
requests carry no credential and aren't on the traffic page. `/_unlinkable/status` has the
counts under `encrypted` (attestations verified and refused, sealed requests sent, receipts
verified, failed and unchecked, why encrypted mode stopped), never content.

## Verify it yourself

1. Open `/_unlinkable`, or run with `--show-traffic`: requests carry a
   session secret, no cookie, no account key.
2. `unlinkable-inference verify` compares the keys the server gives you with your pins
   and the published pins, and prints what the server received.
3. `./verify.sh` rebuilds the binaries in a pinned container and compares
   hashes with a release.
4. Run the reference stack (`compose/`), use it, then read
   `http://127.0.0.1:8250/debug/db` (everything the server has) and try to
   tie a session to the withdrawal that paid for it. `cargo test` does this
   automatically.

## Tests

`cargo test` runs the reference server and the proxy over real sockets:
withdraw, open, stream (OpenAI and Anthropic), close, change, pinning, retries
after lost answers, spent vouchers; then it reads the server's whole database
and checks nothing links.

`cli/tests/encrypted.rs` runs encrypted mode against a real Obscurify server with the real
TEE gateway (`UNLINKABLE_E2E_TEE_BASE=http://127.0.0.1:8251`; skipped without it): OpenAI and
Anthropic tool loops through a recording reverse proxy, checking that no prompt word, tool
name or tool result ever left in plain text (nor reached the server's database or log), that
the account key went with no attestation, chat or receipt, that a swapped encryption key
means nothing is sent, and that every receipt verifies.
