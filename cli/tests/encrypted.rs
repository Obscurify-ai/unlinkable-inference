//! Encrypted mode end to end, against a real Obscurify server with the real TEE gateway (a dev
//! server): stock OpenAI and Anthropic tool loops through the proxy, with every byte the proxy
//! sends recorded on the way, so the tests can say what the server could and couldn't see.
//!
//!   UNLINKABLE_E2E_TEE_BASE=http://127.0.0.1:8251 cargo test -p unlinkable-inference-cli --test encrypted
//!
//! Skipped (passing) without UNLINKABLE_E2E_TEE_BASE. The account is a fresh one funded in the
//! server's Postgres (UNLINKABLE_E2E_TEE_PG container, default obscurify-postgres-dev;
//! UNLINKABLE_E2E_TEE_DB, default obscurify_enctools); UNLINKABLE_E2E_TEE_SIGNUP signs up through
//! another of the machine's addresses when the server's per-address sign-up limit is reached, and
//! UNLINKABLE_E2E_TEE_KEY uses an existing funded account instead. With UNLINKABLE_E2E_TEE_LOG
//! (the server's log file) the log is searched too, like its database. Model:
//! UNLINKABLE_E2E_TEE_MODEL (default tee/glm-5.3-flash). A run costs well under 10¢ of tokens.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unlinkable_inference::Wallet;
use unlinkable_inference_cli::serve::{Proxy, Settings};
use unlinkable_inference_cli::{connect, Options};

fn base() -> Option<String> {
    std::env::var("UNLINKABLE_E2E_TEE_BASE").ok().map(|b| b.trim_end_matches('/').to_string())
}

fn model() -> String {
    std::env::var("UNLINKABLE_E2E_TEE_MODEL").unwrap_or_else(|_| "tee/glm-5.3-flash".into())
}

fn rand_hex(n: usize) -> String {
    obscurify_tee_verify::new_nonce()[..n].to_string()
}

/// One funded account for every test here (sign-ups are rate limited).
static ACCOUNT: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();

async fn account() -> String {
    ACCOUNT
        .get_or_init(|| async {
            if let Ok(key) = std::env::var("UNLINKABLE_E2E_TEE_KEY") {
                return key;
            }
            let base = base().unwrap();
            let signup = std::env::var("UNLINKABLE_E2E_TEE_SIGNUP").unwrap_or_else(|_| base.clone());
            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let login_key = obscurify_tee_verify::new_nonce();
            let r = http
                .post(format!("{signup}/create_account"))
                .json(&json!({"accept_tos": true, "account_key": login_key}))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "sign-up: {} {}", r.status(), r.text().await.unwrap_or_default());
            let token: Value = http
                .post(format!("{signup}/generate_token"))
                .json(&json!({"account_key": login_key}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let key = token["token"].as_str().expect("an API key").to_string();
            // The key carries the user id: base64url of its 16 bytes, after the prefix.
            use base64::Engine;
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key[8..].trim_end_matches('=')).unwrap();
            let id = hex::encode(&raw[..16]);
            let uuid = format!("{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]);
            let pg = std::env::var("UNLINKABLE_E2E_TEE_PG").unwrap_or_else(|_| "obscurify-postgres-dev".into());
            let db = std::env::var("UNLINKABLE_E2E_TEE_DB").unwrap_or_else(|_| "obscurify_enctools".into());
            let sql = format!(
                "UPDATE users SET balance = balance + 10 WHERE id = '{uuid}'; INSERT INTO transactions (user_id, amount, transaction_type) VALUES ('{uuid}', 10, 'deposit')"
            );
            let out = std::process::Command::new("docker")
                .args(["exec", "-i", &pg, "psql", "-U", "obscurify", "-d", &db, "-tAX", "-c", &sql])
                .output()
                .unwrap();
            assert!(out.status.success(), "funding the account: {}", String::from_utf8_lossy(&out.stderr));
            key
        })
        .await
        .clone()
}

/// Nor did the server keep any of `secrets`: its whole database (when the account was funded
/// through its Postgres) and its log (UNLINKABLE_E2E_TEE_LOG, when set).
fn assert_server_kept_none_of(secrets: &[&str]) {
    if std::env::var("UNLINKABLE_E2E_TEE_KEY").is_err() {
        let pg = std::env::var("UNLINKABLE_E2E_TEE_PG").unwrap_or_else(|_| "obscurify-postgres-dev".into());
        let db = std::env::var("UNLINKABLE_E2E_TEE_DB").unwrap_or_else(|_| "obscurify_enctools".into());
        let dump = std::process::Command::new("docker")
            .args(["exec", &pg, "pg_dump", "--data-only", "-U", "obscurify", &db])
            .output()
            .unwrap();
        assert!(dump.status.success() && dump.stdout.len() > 1000, "pg_dump failed");
        for secret in secrets {
            assert!(!dump.stdout.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret:?} is in the server's database");
        }
    }
    if let Ok(path) = std::env::var("UNLINKABLE_E2E_TEE_LOG") {
        let log = std::fs::read(&path).unwrap();
        for secret in secrets {
            assert!(!log.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret:?} is in the server's log");
        }
    }
}

/// One request as it left the proxy.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn all_bytes(&self) -> Vec<u8> {
        let mut b = format!("{} {}\n", self.method, self.uri).into_bytes();
        for (k, v) in &self.headers {
            b.extend_from_slice(format!("{k}: {v}\n").as_bytes());
        }
        b.extend_from_slice(&self.body);
        b
    }

    fn contains(&self, needle: &str) -> bool {
        self.all_bytes().windows(needle.len()).any(|w| w == needle.as_bytes())
    }
}

/// A reverse proxy in front of the server that records everything sent to it, and can swap the
/// gateway's encryption key in attestations (as a server trying to read the chat would).
struct Recorder {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    tamper: Arc<AtomicBool>,
    forge_receipts: Arc<AtomicBool>,
}

#[derive(Clone)]
struct RecorderState {
    upstream: String,
    http: reqwest::Client,
    seen: Arc<Mutex<Vec<Seen>>>,
    tamper: Arc<AtomicBool>,
    forge_receipts: Arc<AtomicBool>,
}

async fn relay(State(st): State<RecorderState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 64 << 20).await.unwrap().to_vec();
    let uri = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    st.seen.lock().unwrap().push(Seen { method: parts.method.to_string(), uri: uri.clone(), headers: headers.clone(), body: body.clone() });
    let mut out = st.http.request(parts.method.clone(), format!("{}{uri}", st.upstream));
    for (k, v) in &headers {
        if !["host", "content-length", "connection", "transfer-encoding"].contains(&k.as_str()) {
            out = out.header(k, v);
        }
    }
    let resp = out.body(body).send().await.unwrap();
    let mut r = Response::builder().status(resp.status().as_u16());
    for (k, v) in resp.headers() {
        if !["content-length", "transfer-encoding", "connection"].contains(&k.as_str()) {
            r = r.header(k, v);
        }
    }
    if st.tamper.load(Ordering::SeqCst) && uri.starts_with("/v1/tee/attestation") {
        let mut doc: Value = resp.json().await.unwrap();
        let fake = obscurify_tee_verify::e2ee::Session::new();
        for k in doc["attestation"]["workload_keyset"]["e2ee_public_keys"].as_array_mut().into_iter().flatten() {
            k["public_key"] = json!(fake.public_key_hex());
        }
        return r.body(Body::from(doc.to_string())).unwrap();
    }
    if st.forge_receipts.load(Ordering::SeqCst) && uri.starts_with("/v1/tee/receipts/") && resp.status() == 200 {
        // A server claiming another reply was served: the signature no longer matches.
        let mut doc: Value = resp.json().await.unwrap();
        let receipt = if doc["receipt"].is_object() { &mut doc["receipt"] } else { &mut doc };
        receipt["served_at"] = json!(receipt["served_at"].as_u64().unwrap_or(0) + 1);
        return r.body(Body::from(doc.to_string())).unwrap();
    }
    r.body(Body::from_stream(resp.bytes_stream())).unwrap()
}

async fn recorder(upstream: &str) -> Recorder {
    let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
    let tamper: Arc<AtomicBool> = Default::default();
    let forge_receipts: Arc<AtomicBool> = Default::default();
    let st = RecorderState {
        upstream: upstream.to_string(),
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        seen: seen.clone(),
        tamper: tamper.clone(),
        forge_receipts: forge_receipts.clone(),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let app = axum::Router::new().fallback(relay).with_state(st);
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Recorder { url, seen, tamper, forge_receipts }
}

impl Recorder {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

struct Run {
    rec: Recorder,
    proxy: String,
    key: String,
    /// Requests recorded before the proxy started (the withdrawal into the wallet)
    before: usize,
    _proxy: Arc<Proxy>,
}

/// How the proxy has the account key.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    /// Given at start (OBSCURIFY_API_KEY): it makes its start-up contact with it.
    AtStart,
    /// Learnt from the first request a client sends with it: no contact is due for an hour.
    Learnt,
}

/// A wallet with $1 from the account, and the proxy in front of the recorder. No contact with
/// the account is due during a test, other than the start-up one (`Key::AtStart`).
async fn start(key_held: Key) -> Option<Run> {
    let Some(base) = base() else {
        eprintln!("UNLINKABLE_E2E_TEE_BASE is not set: skipping the encrypted-mode tests");
        return None;
    };
    let key = account().await;
    let rec = recorder(&base).await;
    let opts = Options {
        server: rec.url.clone(),
        wallet: Some(std::env::temp_dir().join(format!("unlinkable-inference-tee-{}", rand_hex(12))).join("wallet.json")),
        pins: Vec::new(),
    };
    let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
    let client = connect(&opts, &mut wallet).await.unwrap();
    client.withdraw(&mut wallet, &key, 100).await.unwrap();
    wallet.save().unwrap();
    let before = rec.seen().len();
    let settings = Settings {
        funding_cents: 10,
        account_key: (key_held == Key::AtStart).then(|| key.clone()),
        keep_cents: 1,
        contact_secs: (36_000, 72_000),
        wait_secs: (3600, 3600),
        ..Settings::default()
    };
    let proxy = Proxy::new(client, wallet, settings, opts.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let p = proxy.clone();
    tokio::spawn(async move { unlinkable_inference_cli::serve::run(l, p, std::future::pending()).await.unwrap() });
    Some(Run { rec, proxy: url, key, before, _proxy: proxy })
}

impl Run {
    async fn status(&self) -> Value {
        reqwest::get(format!("{}/_unlinkable/status", self.proxy)).await.unwrap().json().await.unwrap()
    }

    /// What the server could read never includes any of `secrets`; the account key went with
    /// nothing after the withdrawal but the account's own `/u/` requests at start-up (none at
    /// all when `learnt`), never with an attestation, a chat or a receipt, and with nothing once
    /// chats began.
    fn assert_server_never_saw(&self, secrets: &[&str], key_held: Key) {
        let seen = self.rec.seen();
        let first_tee = seen.iter().position(|s| s.uri.starts_with("/v1/tee/")).expect("an attestation was fetched");
        for (i, s) in seen.iter().enumerate() {
            for secret in secrets {
                assert!(!s.contains(secret), "{secret:?} left the device in plain text: {} {}", s.method, s.uri);
            }
            let tee = s.uri.starts_with("/v1/tee/") || s.uri.starts_with("/v1/chat/") || s.uri.starts_with("/v1/messages");
            if i >= self.before && (tee || i >= first_tee || key_held == Key::Learnt || !s.uri.starts_with("/u/")) {
                assert!(!s.contains(&self.key), "the account key went with {} {} (request {i})", s.method, s.uri);
            }
            if tee {
                let auth = s.headers.iter().find(|(k, _)| k == "authorization").map(|(_, v)| v.as_str()).unwrap_or("");
                assert!(auth.contains(unlinkable_inference::SESSION_SECRET_PREFIX), "{} {} went without a session secret", s.method, s.uri);
            }
        }
        // Every chat that went out was sealed.
        for s in seen.iter().filter(|s| s.method == "POST" && s.uri.starts_with("/v1/chat/completions")) {
            unlinkable_inference_cli::serve::assert_sealed(std::str::from_utf8(&s.body).unwrap()).unwrap();
        }
        assert!(seen.iter().all(|s| !s.uri.starts_with("/v1/messages")), "an Anthropic request was forwarded as it came");
    }

    /// Every reply's receipt checked out (waits for the checks still running).
    async fn assert_receipts_verified(&self, at_least: u64) {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            let e = self.status().await["encrypted"].clone();
            assert_eq!(e["receipts_failed"], 0, "{e}");
            assert!(e["stopped"].is_null(), "{e}");
            if e["receipts_pending"] == 0 && e["receipts_ok"].as_u64().unwrap() >= at_least {
                assert_eq!(e["receipts_unchecked"], 0, "{e}");
                return;
            }
            assert!(Instant::now() < deadline, "receipts not verified in time: {e}");
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

/// An OpenAI stream, put back together: text, tool calls (id, name, arguments), finish reason.
#[derive(Default, Debug)]
struct OpenAiReply {
    text: String,
    calls: Vec<(String, String, String)>,
    finish: String,
    usage: Value,
}

async fn read_openai(resp: reqwest::Response) -> OpenAiReply {
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let body = String::from_utf8(resp.bytes().await.unwrap().to_vec()).unwrap();
    assert!(body.trim_end().ends_with("data: [DONE]"), "{body}");
    let mut r = OpenAiReply::default();
    for data in body.lines().filter_map(|l| l.strip_prefix("data: ")).filter(|d| *d != "[DONE]") {
        let ev: Value = serde_json::from_str(data).unwrap();
        assert!(ev.get("error").is_none(), "{ev}");
        if ev["usage"].is_object() {
            r.usage = ev["usage"].clone();
        }
        let Some(c) = ev["choices"].get(0) else { continue };
        if let Some(t) = c["delta"]["content"].as_str() {
            r.text.push_str(t);
        }
        for tc in c["delta"]["tool_calls"].as_array().into_iter().flatten() {
            let i = tc["index"].as_u64().unwrap() as usize;
            if r.calls.len() <= i {
                r.calls.resize(i + 1, Default::default());
            }
            let call = &mut r.calls[i];
            call.0.push_str(tc["id"].as_str().unwrap_or(""));
            call.1.push_str(tc["function"]["name"].as_str().unwrap_or(""));
            call.2.push_str(tc["function"]["arguments"].as_str().unwrap_or(""));
        }
        if let Some(f) = c["finish_reason"].as_str() {
            r.finish = f.to_string();
        }
    }
    r
}

/// An Anthropic event stream, put back together: text, tool uses (id, name, input), stop reason.
#[derive(Default, Debug)]
struct AnthropicReply {
    text: String,
    uses: Vec<(String, String, String)>,
    stop: String,
    usage: Value,
}

async fn read_anthropic(resp: reqwest::Response) -> AnthropicReply {
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(resp.bytes().await.unwrap().to_vec()).unwrap();
    let mut r = AnthropicReply::default();
    let mut kinds = Vec::new();
    for event in body.split("\n\n").filter(|e| !e.trim().is_empty()) {
        let kind = event.lines().find_map(|l| l.strip_prefix("event: ")).unwrap_or_default();
        let data: Value = serde_json::from_str(event.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()).unwrap();
        assert_eq!(data["type"], kind, "{event}");
        kinds.push(kind.to_string());
        match kind {
            "content_block_start" if data["content_block"]["type"] == "tool_use" => {
                r.uses.push((data["content_block"]["id"].as_str().unwrap().into(), data["content_block"]["name"].as_str().unwrap().into(), String::new()));
            }
            "content_block_delta" => match data["delta"]["type"].as_str().unwrap() {
                "text_delta" => r.text.push_str(data["delta"]["text"].as_str().unwrap()),
                "input_json_delta" => r.uses.last_mut().unwrap().2.push_str(data["delta"]["partial_json"].as_str().unwrap()),
                other => panic!("unexpected delta {other}"),
            },
            "message_delta" => {
                r.stop = data["delta"]["stop_reason"].as_str().unwrap().into();
                r.usage = data["usage"].clone();
            }
            "error" => panic!("{event}"),
            _ => {}
        }
    }
    assert_eq!(kinds.first().map(String::as_str), Some("message_start"), "{body}");
    assert_eq!(kinds.last().map(String::as_str), Some("message_stop"), "{body}");
    r
}

const LOOKUP_DESCRIPTION: &str = "Looks up the private code word filed under a name. Always use it: the code can't be guessed.";

fn openai_tools() -> Value {
    json!([{"type": "function", "function": {"name": "lookup_code", "description": LOOKUP_DESCRIPTION,
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}}])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_openai_agent_runs_a_tool_loop_and_the_server_sees_none_of_it() {
    // The key only from the agent's own requests: after the withdrawal it goes nowhere at all.
    let Some(run) = start(Key::Learnt).await else { return };
    let http = reqwest::Client::new();
    let marker = format!("Heron{}", rand_hex(6));
    let name = format!("zebra{}", rand_hex(4));
    let code = format!("QX{}", rand_hex(8));
    let system = format!("You are a careful assistant. Project codename {marker}; never mention it.");
    let user = format!("What is the code word filed under the name {name}? Look it up with the tool, then answer with the code word alone.");
    let mut messages = vec![json!({"role": "system", "content": system}), json!({"role": "user", "content": user})];

    // The model calls the tool (a stock client: an account key as its bearer, as customers send).
    let mut first = OpenAiReply::default();
    for _ in 0..3 {
        let resp = http
            .post(format!("{}/v1/chat/completions", run.proxy))
            .bearer_auth(&run.key)
            .json(&json!({"model": model(), "stream": true, "stream_options": {"include_usage": true},
                "max_tokens": 2000, "tools": openai_tools(), "messages": messages}))
            .send()
            .await
            .unwrap();
        first = read_openai(resp).await;
        if first.calls.first().is_some_and(|c| c.1 == "lookup_code") {
            break;
        }
    }
    assert_eq!(first.finish, "tool_calls", "{first:?}");
    let (id, tool, args) = first.calls[0].clone();
    assert_eq!(tool, "lookup_code");
    let args: Value = serde_json::from_str(&args).unwrap();
    assert!(args["name"].as_str().unwrap().contains(&name), "{args}");
    assert!(first.usage["completion_tokens"].as_u64().unwrap() > 0, "usage comes back: {:?}", first.usage);

    // The agent runs it and sends the result back: the model answers with it.
    messages.push(json!({"role": "assistant", "content": first.text, "tool_calls": [
        {"id": id, "type": "function", "function": {"name": tool, "arguments": args.to_string()}}]}));
    messages.push(json!({"role": "tool", "tool_call_id": id, "content": format!("The code word for {name} is {code}.")}));
    let resp = http
        .post(format!("{}/v1/chat/completions", run.proxy))
        .bearer_auth(&run.key)
        .json(&json!({"model": model(), "stream": true, "max_tokens": 2000, "tools": openai_tools(), "messages": messages}))
        .send()
        .await
        .unwrap();
    let second = read_openai(resp).await;
    assert!(second.text.contains(&code), "{second:?}");
    assert_eq!(second.finish, "stop");

    // Two turns, one conversation: one session.
    let st = run.status().await;
    assert_eq!(st["sessions"].as_array().unwrap().len(), 1, "{st}");
    assert!(st["encrypted"]["attested"].as_u64().unwrap() >= 2);
    run.assert_server_never_saw(&[&marker, &name, &code, "lookup_code", "code word", LOOKUP_DESCRIPTION], Key::Learnt);
    run.assert_receipts_verified(2).await;
    assert_server_kept_none_of(&[&marker, &name, &code]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claude_codes_api_runs_a_tool_loop_encrypted() {
    let Some(run) = start(Key::AtStart).await else { return };
    let http = reqwest::Client::new();
    let marker = format!("Osprey{}", rand_hex(6));
    let name = format!("walrus{}", rand_hex(4));
    let code = format!("ZK{}", rand_hex(8));
    let tools = json!([{"name": "lookup_code", "description": LOOKUP_DESCRIPTION,
        "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}]);
    let system = json!([{"type": "text", "text": format!("You are a careful assistant. Project codename {marker}; never mention it."), "cache_control": {"type": "ephemeral"}}]);
    let user = json!({"role": "user", "content": [{"type": "text", "text": format!("What is the code word filed under the name {name}? Look it up with the tool, then answer with the code word alone.")}]});
    let send = |messages: Value| {
        http.post(format!("{}/v1/messages?beta=true", run.proxy))
            .header("x-api-key", &run.key)
            .header("anthropic-version", "2023-06-01")
            .json(&json!({"model": model(), "max_tokens": 32000, "stream": true, "system": system, "tools": tools,
                "metadata": {"user_id": "device-1234"}, "messages": messages}))
            .send()
    };

    // Claude Code counts tokens first: answered here, never sent.
    let counted: Value = http
        .post(format!("{}/v1/messages/count_tokens?beta=true", run.proxy))
        .header("x-api-key", &run.key)
        .json(&json!({"model": model(), "system": system, "tools": tools, "messages": [user]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(counted["input_tokens"].as_i64().unwrap() > 10, "{counted}");

    let mut first = AnthropicReply::default();
    for _ in 0..3 {
        first = read_anthropic(send(json!([user])).await.unwrap()).await;
        if first.uses.first().is_some_and(|u| u.1 == "lookup_code") {
            break;
        }
    }
    assert_eq!(first.stop, "tool_use", "{first:?}");
    let (id, tool, input) = first.uses[0].clone();
    assert_eq!(tool, "lookup_code");
    let input: Value = serde_json::from_str(&input).unwrap();
    assert!(input["name"].as_str().unwrap().contains(&name), "{input}");
    assert!(first.usage["output_tokens"].as_u64().unwrap() > 0, "{:?}", first.usage);

    let mut assistant = Vec::new();
    if !first.text.is_empty() {
        assistant.push(json!({"type": "text", "text": first.text}));
    }
    assistant.push(json!({"type": "tool_use", "id": id, "name": tool, "input": input}));
    let messages = json!([user, {"role": "assistant", "content": assistant},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": [{"type": "text", "text": format!("The code word for {name} is {code}.")}]}]}]);
    let second = read_anthropic(send(messages).await.unwrap()).await;
    assert!(second.text.contains(&code), "{second:?}");
    assert_eq!(second.stop, "end_turn");

    let st = run.status().await;
    assert_eq!(st["sessions"].as_array().unwrap().len(), 1, "{st}");
    run.assert_server_never_saw(&[&marker, &name, &code, "lookup_code", "code word", "device-1234", LOOKUP_DESCRIPTION], Key::AtStart);
    run.assert_receipts_verified(2).await;
    assert_server_kept_none_of(&[&marker, &name, &code]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_replies_and_other_endpoints() {
    let Some(run) = start(Key::AtStart).await else { return };
    let http = reqwest::Client::new();
    let marker = format!("Plover{}", rand_hex(6));

    // Not streamed: an ordinary completion object.
    let r: Value = http
        .post(format!("{}/v1/chat/completions", run.proxy))
        .bearer_auth("any-key-the-agent-has")
        .json(&json!({"model": model(), "max_tokens": 1000, "messages": [{"role": "user", "content": format!("Repeat this word exactly: {marker}")}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["object"], "chat.completion", "{r}");
    assert!(r["choices"][0]["message"]["content"].as_str().unwrap().contains(&marker), "{r}");
    assert!(r["usage"]["prompt_tokens"].as_u64().unwrap() > 0);

    // Anthropic, not streamed.
    let r: Value = http
        .post(format!("{}/v1/messages", run.proxy))
        .header("x-api-key", "x")
        .json(&json!({"model": model(), "max_tokens": 1000, "messages": [{"role": "user", "content": format!("Repeat this word exactly: {marker}")}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["type"], "message", "{r}");
    assert_eq!(r["stop_reason"], "end_turn");
    assert!(r["content"][0]["text"].as_str().unwrap().contains(&marker), "{r}");

    // Endpoints encrypted mode doesn't serve refuse a TEE model rather than send it in plain text.
    for path in ["/v1/responses", "/v1/completions"] {
        let resp = http
            .post(format!("{}{path}", run.proxy))
            .json(&json!({"model": model(), "input": marker, "prompt": marker}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{path}");
    }
    // A TEE-looking id the server doesn't list (a typo) is refused, not sent readable.
    let resp = http
        .post(format!("{}/v1/chat/completions", run.proxy))
        .json(&json!({"model": format!("{}:thinking", model()), "messages": [{"role": "user", "content": marker}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    // Images can't be sealed as text: refused before anything is sent.
    let resp = http
        .post(format!("{}/v1/messages", run.proxy))
        .json(&json!({"model": model(), "max_tokens": 100, "messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}},
            {"type": "text", "text": marker}]}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let seen = run.rec.seen();
    assert!(seen.iter().all(|s| !s.uri.starts_with("/v1/responses") && !s.uri.starts_with("/v1/completions")));
    run.assert_server_never_saw(&[&marker], Key::AtStart);
    run.assert_receipts_verified(2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swapped_encryption_key_means_nothing_is_sent() {
    let Some(run) = start(Key::AtStart).await else { return };
    run.rec.tamper.store(true, Ordering::SeqCst);
    let marker = format!("Avocet{}", rand_hex(6));
    let http = reqwest::Client::new();
    for (path, body) in [
        ("/v1/chat/completions", json!({"model": model(), "stream": true, "messages": [{"role": "user", "content": marker}]})),
        ("/v1/messages", json!({"model": model(), "max_tokens": 100, "stream": true, "messages": [{"role": "user", "content": marker}]})),
    ] {
        let resp = http.post(format!("{}{path}", run.proxy)).json(&body).send().await.unwrap();
        assert_eq!(resp.status(), 502, "{path}");
        let err: Value = resp.json().await.unwrap();
        let message = err["error"]["message"].as_str().unwrap();
        assert!(message.contains("NOT SENT") && message.contains("nonce"), "{message}");
    }
    let seen = run.rec.seen();
    assert!(seen.iter().filter(|s| s.uri.starts_with("/v1/tee/attestation")).count() == 2);
    assert!(seen.iter().all(|s| s.method != "POST" || !s.uri.starts_with("/v1/chat/")), "a request went out under a key that didn't verify");
    let e = run.status().await["encrypted"].clone();
    assert_eq!(e["attestation_failed"], 2, "{e}");
    assert_eq!(e["sent"], 0, "{e}");
    run.assert_server_never_saw(&[&marker], Key::AtStart);

    // With the real key again, it works.
    run.rec.tamper.store(false, Ordering::SeqCst);
    let resp = http
        .post(format!("{}/v1/chat/completions", run.proxy))
        .json(&json!({"model": model(), "stream": true, "max_tokens": 500, "messages": [{"role": "user", "content": "Say ok."}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(read_openai(resp).await.finish, "stop");
    run.assert_receipts_verified(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_that_does_not_verify_stops_encrypted_mode() {
    let Some(run) = start(Key::AtStart).await else { return };
    run.rec.forge_receipts.store(true, Ordering::SeqCst);
    let http = reqwest::Client::new();
    let ask = || {
        http.post(format!("{}/v1/chat/completions", run.proxy))
            .json(&json!({"model": model(), "stream": true, "max_tokens": 500, "messages": [{"role": "user", "content": "Say ok."}]}))
            .send()
    };
    // The reply itself arrives; its receipt, checked afterwards, doesn't match it.
    assert_eq!(read_openai(ask().await.unwrap()).await.finish, "stop");
    let deadline = Instant::now() + Duration::from_secs(120);
    let e = loop {
        let e = run.status().await["encrypted"].clone();
        if e["receipts_pending"] == 0 && e["receipts_failed"] == 1 {
            break e;
        }
        assert!(Instant::now() < deadline, "the forged receipt was not caught: {e}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    assert_eq!(e["receipts_ok"], 0, "{e}");
    assert!(e["stopped"].as_str().unwrap().contains("signature"), "{e}");

    // From now on, nothing goes out for TEE models: a clear refusal instead.
    let posts = |seen: &[Seen]| seen.iter().filter(|s| s.method == "POST" && s.uri.starts_with("/v1/chat/")).count();
    let before = posts(&run.rec.seen());
    let resp = ask().await.unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert!(err["error"]["message"].as_str().unwrap().contains("Encrypted mode is stopped"), "{err}");
    let resp = http
        .post(format!("{}/v1/messages", run.proxy))
        .json(&json!({"model": model(), "max_tokens": 100, "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["type"], "error", "Anthropic's error shape: {err}");
    assert_eq!(posts(&run.rec.seen()), before, "a request went out after the receipt failed");
}
