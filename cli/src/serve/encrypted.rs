//! Encrypted mode: TEE models, end to end encrypted, with tools.
//!
//! A request that names a model the server lists with `"e2ee": true` is never forwarded as it
//! came. For each one the proxy
//!
//! 1. turns an Anthropic Messages request into a chat request (system, text, `tool_use`,
//!    `tool_result`, tools with `input_schema`),
//! 2. writes tools, tool calls and tool results into the message text
//!    ([`ToolText`], one tag per conversation for the conversation's whole life), since an
//!    encrypted request may carry only `{role, content}` messages,
//! 3. asks the gateway for an attestation bound to a fresh nonce, with the conversation's
//!    session secret, and checks it (`verify_attestation`: nonce binding, Intel TDX, the measured
//!    gateway code, the release; the release may be unchecked). Nothing is sent unless it
//!    verifies,
//! 4. encrypts every message to the attested key with a fresh key pair, refuses to send a body
//!    that is not wholly sealed ([`assert_sealed`]), and sends it on the session,
//! 5. decrypts the reply stream, pulls the tagged tool calls out of the text and answers in the
//!    client's own API (OpenAI chunks with `tool_calls`, or Anthropic events with `tool_use`),
//! 6. then fetches the reply's signed receipt and checks it against the bytes sent and received.
//!    A receipt that fails a check stops encrypted mode for the rest of the run.
//!
//! The server sees the model, the number of messages and their roles, the sizes of the
//! encrypted texts, the output limit, timing and token counts. It never sees the prompt, the
//! reply, the tool definitions or the tool calls, and never the account key: attestation,
//! chat and receipt all go out with the session secret.

use super::{now, text, Entry, Proxy};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::StreamExt;
use obscurify_tee_verify::e2ee::{self, looks_encrypted};
use obscurify_tee_verify::tooltext::{ToolCall, ToolText};
use obscurify_tee_verify::{verify, verify_attestation, Evidence, Status};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Output limit stated when the client sets none.
const DEFAULT_MAX_TOKENS: i64 = 8192;
/// The most a private session may state (the server's `SESSION_MAX_OUTPUT`); pricier models
/// get less, and the server's 400 says how much (see [`stated_limit`]).
const SESSION_MAX_TOKENS: i64 = 32_000;
/// How long the model list is trusted.
const CATALOGUE_SECS: u64 = 600;
const ROUTE: &str = "e2ee";
const REASONING_EFFORTS: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh"];

/// What the server lists: every id, and which take encrypted requests.
struct Catalogue {
    at: Instant,
    ids: HashSet<String>,
    e2ee: HashSet<String>,
}

/// Counts for the status page: what was checked, never what was said.
#[derive(Default)]
struct Stats {
    attested: u64,
    attestation_failed: u64,
    sent: u64,
    receipts_ok: u64,
    receipts_failed: u64,
    receipts_unchecked: u64,
    receipts_pending: u64,
    /// Replies whose tool call came back as an API field, outside the encryption
    plain_tool_calls: u64,
    last_release: Option<String>,
    last_tcb: Option<String>,
    last_error: Option<String>,
}

#[derive(Default)]
pub(super) struct Encrypted {
    catalogue: tokio::sync::Mutex<Option<Catalogue>>,
    /// One tool-call tag per conversation (session key), kept after its session closes, so the
    /// conversation's history is written the same way on every request.
    tags: Mutex<HashMap<String, ToolText>>,
    stats: Mutex<Stats>,
    /// Set when a receipt fails: no encrypted request goes out for the rest of the run.
    stopped: Mutex<Option<String>>,
}

impl Encrypted {
    pub(super) fn status(&self) -> Value {
        let s = self.stats.lock().unwrap();
        json!({
            "attested": s.attested,
            "attestation_failed": s.attestation_failed,
            "sent": s.sent,
            "receipts_ok": s.receipts_ok,
            "receipts_failed": s.receipts_failed,
            "receipts_unchecked": s.receipts_unchecked,
            "receipts_pending": s.receipts_pending,
            "plain_tool_calls": s.plain_tool_calls,
            "last_release_check": s.last_release,
            "last_tcb_status": s.last_tcb,
            "last_error": s.last_error,
            "stopped": *self.stopped.lock().unwrap(),
        })
    }

    fn note_error(&self, e: &str) {
        self.stats.lock().unwrap().last_error = Some(e.chars().take(300).collect());
    }
}

/// Keeps a session from being closed while it is in use; released when dropped.
struct Busy(Arc<Entry>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.last_used.store(now(), Ordering::SeqCst);
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// An error in the client's API: Anthropic's shape for /v1/messages, OpenAI's otherwise.
fn refuse(anthropic: bool, status: StatusCode, message: &str) -> Response {
    if anthropic {
        let kind = match status.as_u16() {
            400 => "invalid_request_error",
            402 => "billing_error",
            _ => "api_error",
        };
        return (status, Json(json!({"type": "error", "error": {"type": kind, "message": message}}))).into_response();
    }
    text(status, message)
}

/// Refuses a body that isn't wholly sealed: only the fields this module writes, every message
/// `{role, content}` with encrypted content, no escapes (the server reads the output limit from
/// the raw bytes). No silent downgrade to a plain request.
pub fn assert_sealed(body: &str) -> Result<(), String> {
    if body.contains('\\') {
        return Err("the sealed request has an escaped character".into());
    }
    let b: Value = serde_json::from_str(body).map_err(|e| format!("the sealed request isn't JSON: {e}"))?;
    let fields = b.as_object().ok_or("the sealed request isn't an object")?;
    for k in fields.keys() {
        if !["model", "messages", "stream", "stream_options", "max_tokens", "reasoning_effort"].contains(&k.as_str()) {
            return Err(format!("the sealed request has a field \"{k}\" that would travel in plain text"));
        }
    }
    let messages = b["messages"].as_array().filter(|m| !m.is_empty()).ok_or("no messages to send")?;
    for m in messages {
        let mut keys: Vec<&String> = m.as_object().ok_or("a message isn't an object")?.keys().collect();
        keys.sort();
        if keys != ["content", "role"] {
            return Err(format!("a sealed message has fields other than role and content ({keys:?})"));
        }
        match &m["content"] {
            Value::Null => {}
            Value::String(s) if looks_encrypted(s) => {}
            _ => return Err("a message's content isn't encrypted".into()),
        }
    }
    Ok(())
}

/// The limit the server's 400 names ("… to at most N for this model").
fn stated_limit(error: &str) -> Option<i64> {
    let at = error.find("at most ")? + "at most ".len();
    let digits: String = error[at..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok().filter(|n: &i64| *n > 0)
}

/// Text of an Anthropic content value (a string or text blocks); anything else is refused.
fn anthropic_text(content: &Value) -> Result<String, String> {
    match content {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Array(blocks) => {
            let mut out = Vec::new();
            for b in blocks {
                match b["type"].as_str() {
                    Some("text") => out.push(b["text"].as_str().unwrap_or_default().to_string()),
                    Some("image") | Some("document") => {
                        return Err("Encrypted models take text only: this message has an image or a file. Pick another model for it.".into())
                    }
                    _ => {}
                }
            }
            Ok(out.join("\n\n"))
        }
        other => Ok(other.to_string()),
    }
}

/// An Anthropic Messages request as an OpenAI chat request (what [`ToolText`] reads).
fn anthropic_to_openai(body: &Value) -> Result<Value, String> {
    let mut messages = Vec::new();
    let system = anthropic_text(&body["system"])?;
    if !system.is_empty() {
        messages.push(json!({"role": "system", "content": system}));
    }
    for m in body["messages"].as_array().ok_or("The request has no messages.")? {
        let role = m["role"].as_str().unwrap_or("user");
        // Claude Code puts system messages among the others: they join the system prompt.
        if role == "system" {
            messages.push(json!({"role": "system", "content": anthropic_text(&m["content"])?}));
            continue;
        }
        let Value::Array(blocks) = &m["content"] else {
            messages.push(json!({"role": role, "content": anthropic_text(&m["content"])?}));
            continue;
        };
        if role == "assistant" {
            let mut texts = Vec::new();
            let mut calls = Vec::new();
            for b in blocks {
                match b["type"].as_str() {
                    Some("text") => texts.push(b["text"].as_str().unwrap_or_default().to_string()),
                    Some("tool_use") => calls.push(json!({
                        "id": b["id"], "type": "function",
                        "function": {"name": b["name"], "arguments": b["input"].to_string()},
                    })),
                    // Thinking (and anything else) is not sent back.
                    _ => {}
                }
            }
            let mut msg = json!({"role": "assistant", "content": texts.join("\n\n")});
            if !calls.is_empty() {
                msg["tool_calls"] = Value::Array(calls);
            }
            messages.push(msg);
            continue;
        }
        let mut texts = Vec::new();
        for b in blocks {
            match b["type"].as_str() {
                Some("tool_result") => {
                    let mut result = anthropic_text(&b["content"])?;
                    if b["is_error"] == true {
                        result = format!("Error: {result}");
                    }
                    messages.push(json!({"role": "tool", "tool_call_id": b["tool_use_id"], "content": result}));
                }
                Some("text") => texts.push(b["text"].as_str().unwrap_or_default().to_string()),
                Some("image") | Some("document") => {
                    return Err("Encrypted models take text only: this message has an image or a file. Pick another model for it.".into())
                }
                _ => {}
            }
        }
        if !texts.is_empty() {
            messages.push(json!({"role": "user", "content": texts.join("\n\n")}));
        }
    }
    // Client tools only: server tools (web search and the like) can't run here.
    let tools: Vec<Value> = body["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| t.get("input_schema").is_some() && t["type"].as_str().is_none_or(|k| k == "custom"))
        .map(|t| json!({"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}))
        .collect();
    Ok(json!({"messages": messages, "tools": tools}))
}

/// A rough local count for `/v1/messages/count_tokens`: sending the request to the server to
/// count would show it the prompt.
fn estimate_tokens(body: &Value) -> i64 {
    let size = body["system"].to_string().len() + body["messages"].to_string().len() + body["tools"].to_string().len();
    (size / 4) as i64 + 1
}

impl Proxy {
    /// Does `model` take encrypted requests? From the server's model list (no credential),
    /// cached. `Err` when the list can't be had and the id looks like a TEE model: it is then
    /// refused rather than sent in plain text.
    pub(super) async fn is_e2ee(&self, model: &str) -> Result<bool, String> {
        let mut cat = self.encrypted.catalogue.lock().await;
        let fresh = cat.as_ref().is_some_and(|c| {
            let age = c.at.elapsed().as_secs();
            age < CATALOGUE_SECS && (c.ids.contains(model) || age < 30)
        });
        if !fresh {
            match self.fetch_catalogue().await {
                Ok(c) => *cat = Some(c),
                Err(e) if cat.is_none() => {
                    if model.starts_with("tee/") {
                        return Err(format!("couldn't get the server's model list to check that {model} is encrypted ({e}); nothing was sent"));
                    }
                    return Ok(false);
                }
                Err(_) => {}
            }
        }
        let Some(c) = cat.as_ref() else { return Ok(false) };
        // An id that looks like a TEE model but isn't listed (a typo, a `:thinking` twin that
        // doesn't exist) would go out readable: refused instead.
        if model.starts_with("tee/") && !c.ids.contains(model) {
            return Err(format!("{model} isn't a model the server lists, so it can't be sent encrypted; nothing was sent"));
        }
        Ok(c.e2ee.contains(model))
    }

    async fn has_thinking_twin(&self, model: &str) -> bool {
        let cat = self.encrypted.catalogue.lock().await;
        cat.as_ref().is_some_and(|c| c.ids.contains(&format!("{model}:thinking")))
    }

    async fn fetch_catalogue(&self) -> anyhow::Result<Catalogue> {
        let r = self.client.transport.send(unlinkable_inference::net::Request::get("/v1/models")).await?;
        let status = r.status;
        let v: Value = serde_json::from_slice(&r.bytes().await?)?;
        anyhow::ensure!(status == 200, "HTTP {status}");
        let mut c = Catalogue { at: Instant::now(), ids: HashSet::new(), e2ee: HashSet::new() };
        for m in v["data"].as_array().into_iter().flatten() {
            if let Some(id) = m["id"].as_str() {
                c.ids.insert(id.to_string());
                if m["e2ee"] == true {
                    c.e2ee.insert(id.to_string());
                }
            }
        }
        Ok(c)
    }

    fn tee_options(&self) -> obscurify_tee_verify::Options {
        obscurify_tee_verify::Options {
            pccs_url: format!("{}/tee/pccs", self.opts.server),
            base_rpc_url: self.settings.tee_base_rpc.clone(),
            now_secs: None,
        }
    }
}

/// Where the reply goes: the client's API, streamed or whole.
enum Shape {
    OpenAi { stream: bool, include_usage: bool },
    Anthropic { stream: bool },
}

/// One request in encrypted mode. `route` is the path without its query.
pub(super) async fn handle(proxy: Arc<Proxy>, route: &str, path: &str, headers: &HeaderMap, body: Value) -> Response {
    let anthropic = route.starts_with("/v1/messages");
    if route == "/v1/messages/count_tokens" {
        return Json(json!({"input_tokens": estimate_tokens(&body)})).into_response();
    }
    if route != "/v1/messages" && route != "/v1/chat/completions" {
        return refuse(
            anthropic,
            StatusCode::BAD_REQUEST,
            "Encrypted (TEE) models are served by this proxy on /v1/chat/completions and /v1/messages only; nothing was sent.",
        );
    }
    if let Some(why) = proxy.encrypted.stopped.lock().unwrap().clone() {
        return refuse(
            anthropic,
            StatusCode::BAD_REQUEST,
            &format!("Encrypted mode is stopped for this proxy run: {why}. Nothing was sent. Restart the proxy to try again."),
        );
    }
    let model = body["model"].as_str().unwrap_or_default().to_string();
    let (chat, shape, mut effort) = if anthropic {
        let chat = match anthropic_to_openai(&body) {
            Ok(c) => c,
            Err(e) => return refuse(true, StatusCode::BAD_REQUEST, &e),
        };
        (chat, Shape::Anthropic { stream: body["stream"] == true }, None)
    } else {
        let effort = body["reasoning_effort"].as_str().filter(|e| REASONING_EFFORTS.contains(e)).map(str::to_string);
        let shape = Shape::OpenAi { stream: body["stream"] == true, include_usage: body["stream_options"]["include_usage"] == true };
        (body.clone(), shape, effort)
    };
    // The plain id of a model with a `:thinking` twin thinks unless told not to.
    if effort.is_none() && (!anthropic || body["thinking"]["type"] != "enabled") && proxy.has_thinking_twin(&model).await {
        effort = Some("none".into());
    }
    let asked = ["max_tokens", "max_completion_tokens"].iter().find_map(|k| body[*k].as_i64()).filter(|n| *n > 0);
    let mut max_tokens = asked.unwrap_or(DEFAULT_MAX_TOKENS).min(SESSION_MAX_TOKENS);

    proxy.learn_account_key(headers);
    let key = proxy.session_key(path, headers, &body);
    if let Some(at) = proxy.still_held(&key) {
        return super::refilling(at);
    }
    let tags = proxy.encrypted.tags.lock().unwrap().entry(key.clone()).or_default().clone();
    let messages = match tags.to_text_messages(&chat) {
        Ok(m) => m,
        Err(e) => return refuse(anthropic, StatusCode::BAD_REQUEST, &e.0),
    };

    // 1. A fresh attestation, on the session, checked before anything is sent.
    let nonce = obscurify_tee_verify::new_nonce();
    let route_header = vec![("x-obscurify-tee-route".to_string(), ROUTE.to_string())];
    let att_path = format!("/v1/tee/attestation?model={}&nonce={nonce}", urlencode(&model));
    let (entry, resp) = match proxy.send_on_session(&key, "GET", &att_path, &route_header, b"", false, false).await {
        Ok(sent) => sent,
        Err(refused) => return refused,
    };
    let busy = Busy(entry.clone());
    let status = resp.status;
    let attestation_json = match resp.bytes().await {
        Ok(b) => String::from_utf8_lossy(&b).to_string(),
        Err(e) => return refuse(anthropic, StatusCode::BAD_GATEWAY, &format!("couldn't read the attestation: {e:#}; nothing was sent")),
    };
    drop(busy);
    if status != 200 {
        let e = format!("the gateway's attestation for {model} failed (HTTP {status}): {}; nothing was sent", attestation_json.chars().take(300).collect::<String>());
        proxy.encrypted.stats.lock().unwrap().attestation_failed += 1;
        proxy.encrypted.note_error(&e);
        return refuse(anthropic, StatusCode::BAD_GATEWAY, &e);
    }
    let attested = verify_attestation(&attestation_json, &nonce, &proxy.tee_options()).await;
    let model_key = match attested.e2ee_public_key.clone().filter(|_| attested.verified) {
        Some(k) => k,
        None => {
            let failed: Vec<String> = attested
                .checks
                .iter()
                .filter(|c| c.status != Status::Pass && !(c.id == "approved_release" && c.status == Status::Unchecked))
                .map(|c| format!("{}: {}", c.label, c.detail))
                .collect();
            let e = format!("NOT SENT: the gateway's attestation for {model} did not verify ({})", failed.join("; "));
            proxy.encrypted.stats.lock().unwrap().attestation_failed += 1;
            proxy.encrypted.note_error(&e);
            return refuse(anthropic, StatusCode::BAD_GATEWAY, &e);
        }
    };
    {
        let mut s = proxy.encrypted.stats.lock().unwrap();
        s.attested += 1;
        s.last_release = attested.checks.iter().find(|c| c.id == "approved_release").map(|c| format!("{:?}", c.status).to_lowercase());
        s.last_tcb = attested.tcb_status.clone();
    }

    // 2. Sealed to the attested key with a key pair of this request's own, and sent.
    let keys = e2ee::Session::new();
    let mut retried = false;
    let (busy, resp, plain) = loop {
        let mut request = json!({
            "model": model,
            "messages": messages,
            "stream": true,
            "stream_options": {"include_usage": true},
            "max_tokens": max_tokens,
        });
        if let Some(effort) = &effort {
            request["reasoning_effort"] = json!(effort);
        }
        let sealed = match keys.encrypt_request(&model_key, &request.to_string()) {
            Ok(s) => s,
            Err(e) => return refuse(anthropic, StatusCode::BAD_REQUEST, &e.0),
        };
        if let Err(e) = assert_sealed(&sealed.body) {
            proxy.encrypted.note_error(&e);
            return refuse(anthropic, StatusCode::INTERNAL_SERVER_ERROR, &format!("NOT SENT: {e}"));
        }
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            (e2ee::HEADER_CLIENT_KEY.to_string(), keys.public_key_hex().to_string()),
            (e2ee::HEADER_MODEL_KEY.to_string(), model_key.clone()),
            (e2ee::HEADER_SIGNING_ALGO.to_string(), e2ee::SIGNING_ALGO.to_string()),
        ];
        let (entry, resp) = match proxy.send_on_session(&key, "POST", "/v1/chat/completions", &headers, sealed.body.as_bytes(), false, false).await {
            Ok(sent) => sent,
            Err(refused) => return refused,
        };
        proxy.encrypted.stats.lock().unwrap().sent += 1;
        let busy = Busy(entry);
        if resp.status == 200 {
            break (busy, resp, sealed.plain);
        }
        let status = resp.status;
        let error = resp.bytes().await.map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
        // A pricier model allows less output than asked: state what the server says, once.
        if status == 400 && !retried {
            if let Some(limit) = stated_limit(&error).filter(|l| *l < max_tokens) {
                retried = true;
                max_tokens = limit;
                continue;
            }
        }
        let message = serde_json::from_str::<Value>(&error)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().or(v["error"].as_str()).map(str::to_string))
            .unwrap_or(error);
        proxy.encrypted.note_error(&format!("HTTP {status}: {message}"));
        return refuse(anthropic, StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), &message);
    };
    let receipt_id = resp.header("x-obscurify-tee-receipt").map(str::to_string);
    let route = resp.header("x-obscurify-tee-route").map(str::to_string);
    let Some(receipt_id) = receipt_id.filter(|_| route.as_deref() == Some(ROUTE)) else {
        let e = format!("the reply wasn't end-to-end encrypted (route {}, no receipt); not used", route.unwrap_or_else(|| "none".into()));
        proxy.encrypted.note_error(&e);
        return refuse(anthropic, StatusCode::BAD_GATEWAY, &e);
    };

    // 3. The reply, decrypted as it streams, in the client's API.
    let estimate = plain.len() as i64 / 4;
    let mut out: Box<dyn Format> = match shape {
        Shape::OpenAi { stream, include_usage } => Box::new(OpenAi::new(&model, stream, include_usage)),
        Shape::Anthropic { stream } => Box::new(Anthropic::new(&model, stream, estimate)),
    };
    let streaming = out.streaming();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(64);
    let job = Reply { proxy: proxy.clone(), busy, keys, tags, receipt_id, model, plain, attestation_json, nonce };
    tokio::spawn(async move { job.run(resp, out.as_mut(), tx).await });
    if streaming {
        let body = futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|x| (x, rx)) });
        let mut r = Response::new(Body::from_stream(body));
        r.headers_mut().insert("content-type", HeaderValue::from_static("text/event-stream"));
        r.headers_mut().insert("cache-control", HeaderValue::from_static("no-cache"));
        return r;
    }
    // Whole: one piece, or an error.
    match rx.recv().await {
        Some(Ok(b)) => {
            let mut r = Response::new(Body::from(b));
            r.headers_mut().insert("content-type", HeaderValue::from_static("application/json"));
            r
        }
        Some(Err(e)) => refuse(anthropic, StatusCode::BAD_GATEWAY, &e.to_string()),
        None => refuse(anthropic, StatusCode::BAD_GATEWAY, "the reply ended early"),
    }
}

/// What the decrypted reply turns into, for one client API.
trait Format: Send {
    fn streaming(&self) -> bool;
    /// Sent before anything else (streams only).
    fn start(&mut self) -> String;
    fn text(&mut self, text: &str) -> String;
    fn reasoning(&mut self, text: &str) -> String;
    /// The end: the calls found, the upstream finish reason, its usage.
    fn done(&mut self, calls: &[ToolCall], finish: &str, usage: &Value) -> String;
    /// A stream that fails after it began.
    fn error(&mut self, message: &str) -> String;
}

fn random_id(prefix: &str) -> String {
    format!("{prefix}{}", &obscurify_tee_verify::new_nonce()[..24])
}

struct OpenAi {
    id: String,
    model: String,
    created: u64,
    stream: bool,
    include_usage: bool,
    content: String,
    reasoning: String,
}

impl OpenAi {
    fn new(model: &str, stream: bool, include_usage: bool) -> Self {
        Self { id: random_id("chatcmpl-tee-"), model: model.into(), created: now(), stream, include_usage, content: String::new(), reasoning: String::new() }
    }

    fn chunk(&self, delta: Value, finish: Option<&str>) -> String {
        let c = json!({"id": self.id, "object": "chat.completion.chunk", "created": self.created, "model": self.model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
        format!("data: {c}\n\n")
    }
}

fn finish_reason(calls: &[ToolCall], finish: &str) -> String {
    match (calls.is_empty(), finish) {
        (false, _) => "tool_calls".into(),
        (true, "tool_calls") | (true, "") => "stop".into(),
        (true, f) => f.into(),
    }
}

fn arguments_object(call: &ToolCall) -> Value {
    if call.arguments.is_object() {
        call.arguments.clone()
    } else {
        json!({"value": call.arguments})
    }
}

impl Format for OpenAi {
    fn streaming(&self) -> bool {
        self.stream
    }

    fn start(&mut self) -> String {
        self.chunk(json!({"role": "assistant", "content": ""}), None)
    }

    fn text(&mut self, text: &str) -> String {
        if !self.stream {
            self.content.push_str(text);
            return String::new();
        }
        self.chunk(json!({"content": text}), None)
    }

    fn reasoning(&mut self, text: &str) -> String {
        if !self.stream {
            self.reasoning.push_str(text);
            return String::new();
        }
        self.chunk(json!({"reasoning_content": text}), None)
    }

    fn done(&mut self, calls: &[ToolCall], finish: &str, usage: &Value) -> String {
        let finish = finish_reason(calls, finish);
        let calls: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(i, c)| {
                json!({"index": i, "id": random_id("call_"), "type": "function",
                    "function": {"name": c.name, "arguments": arguments_object(c).to_string()}})
            })
            .collect();
        if !self.stream {
            let mut message = json!({"role": "assistant", "content": if self.content.is_empty() && !calls.is_empty() { Value::Null } else { json!(self.content) }});
            if !self.reasoning.is_empty() {
                message["reasoning_content"] = json!(self.reasoning);
            }
            if !calls.is_empty() {
                message["tool_calls"] = Value::Array(calls);
            }
            let mut whole = json!({"id": self.id, "object": "chat.completion", "created": self.created, "model": self.model,
                "choices": [{"index": 0, "message": message, "finish_reason": finish}]});
            if !usage.is_null() {
                whole["usage"] = usage.clone();
            }
            return whole.to_string();
        }
        let mut out = String::new();
        for c in calls {
            out.push_str(&self.chunk(json!({"tool_calls": [c]}), None));
        }
        out.push_str(&self.chunk(json!({}), Some(&finish)));
        if self.include_usage && !usage.is_null() {
            let u = json!({"id": self.id, "object": "chat.completion.chunk", "created": self.created, "model": self.model, "choices": [], "usage": usage});
            out.push_str(&format!("data: {u}\n\n"));
        }
        out.push_str("data: [DONE]\n\n");
        out
    }

    fn error(&mut self, message: &str) -> String {
        format!("data: {}\n\n", json!({"error": {"message": message, "type": "unlinkable_inference_cli_error"}}))
    }
}

struct Anthropic {
    id: String,
    model: String,
    stream: bool,
    input_estimate: i64,
    /// Index of the next content block
    index: usize,
    text_open: bool,
    text: String,
    last_ping: Instant,
}

impl Anthropic {
    fn new(model: &str, stream: bool, input_estimate: i64) -> Self {
        Self { id: random_id("msg_tee_"), model: model.into(), stream, input_estimate, index: 0, text_open: false, text: String::new(), last_ping: Instant::now() }
    }

    fn event(kind: &str, data: Value) -> String {
        format!("event: {kind}\ndata: {data}\n\n")
    }
}

fn anthropic_usage(usage: &Value, estimate: i64) -> Value {
    json!({
        "input_tokens": usage["prompt_tokens"].as_i64().unwrap_or(estimate),
        "output_tokens": usage["completion_tokens"].as_i64().unwrap_or(0),
    })
}

fn stop_reason(calls: &[ToolCall], finish: &str) -> &'static str {
    if !calls.is_empty() {
        "tool_use"
    } else if finish == "length" {
        "max_tokens"
    } else {
        "end_turn"
    }
}

impl Format for Anthropic {
    fn streaming(&self) -> bool {
        self.stream
    }

    fn start(&mut self) -> String {
        Self::event(
            "message_start",
            json!({"type": "message_start", "message": {"id": self.id, "type": "message", "role": "assistant", "model": self.model,
                "content": [], "stop_reason": null, "stop_sequence": null,
                "usage": {"input_tokens": self.input_estimate, "output_tokens": 1}}}),
        )
    }

    fn text(&mut self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        if !self.stream {
            self.text.push_str(text);
            return String::new();
        }
        let mut out = String::new();
        if !self.text_open {
            self.text_open = true;
            out.push_str(&Self::event(
                "content_block_start",
                json!({"type": "content_block_start", "index": self.index, "content_block": {"type": "text", "text": ""}}),
            ));
        }
        out.push_str(&Self::event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": self.index, "delta": {"type": "text_delta", "text": text}}),
        ));
        out
    }

    /// Thinking isn't passed on (it would need a signature); a ping now and then shows the
    /// reply is alive.
    fn reasoning(&mut self, _text: &str) -> String {
        if !self.stream || self.last_ping.elapsed() < Duration::from_secs(5) {
            return String::new();
        }
        self.last_ping = Instant::now();
        Self::event("ping", json!({"type": "ping"}))
    }

    fn done(&mut self, calls: &[ToolCall], finish: &str, usage: &Value) -> String {
        let stop = stop_reason(calls, finish);
        let usage = anthropic_usage(usage, self.input_estimate);
        let uses: Vec<(String, &ToolCall)> = calls.iter().map(|c| (random_id("toolu_tee_"), c)).collect();
        if !self.stream {
            let mut content = Vec::new();
            if !self.text.is_empty() || uses.is_empty() {
                content.push(json!({"type": "text", "text": self.text}));
            }
            for (id, c) in &uses {
                content.push(json!({"type": "tool_use", "id": id, "name": c.name, "input": arguments_object(c)}));
            }
            return json!({"id": self.id, "type": "message", "role": "assistant", "model": self.model, "content": content,
                "stop_reason": stop, "stop_sequence": null, "usage": usage})
            .to_string();
        }
        let mut out = String::new();
        // Always at least one block, even when the whole budget went to thinking.
        if !self.text_open && uses.is_empty() {
            out.push_str(&self.text(" "));
        }
        if self.text_open {
            out.push_str(&Self::event("content_block_stop", json!({"type": "content_block_stop", "index": self.index})));
            self.index += 1;
            self.text_open = false;
        }
        for (id, c) in &uses {
            out.push_str(&Self::event(
                "content_block_start",
                json!({"type": "content_block_start", "index": self.index,
                    "content_block": {"type": "tool_use", "id": id, "name": c.name, "input": {}}}),
            ));
            out.push_str(&Self::event(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": self.index,
                    "delta": {"type": "input_json_delta", "partial_json": arguments_object(c).to_string()}}),
            ));
            out.push_str(&Self::event("content_block_stop", json!({"type": "content_block_stop", "index": self.index})));
            self.index += 1;
        }
        out.push_str(&Self::event(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": null}, "usage": usage}),
        ));
        out.push_str(&Self::event("message_stop", json!({"type": "message_stop"})));
        out
    }

    fn error(&mut self, message: &str) -> String {
        Self::event("error", json!({"type": "error", "error": {"type": "api_error", "message": message}}))
    }
}

/// One reply being read, and what its receipt is checked against.
struct Reply {
    proxy: Arc<Proxy>,
    busy: Busy,
    keys: e2ee::Session,
    tags: ToolText,
    receipt_id: String,
    model: String,
    plain: String,
    attestation_json: String,
    nonce: String,
}

type Sender = tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>;

impl Reply {
    async fn run(self, resp: unlinkable_inference::net::Response, out: &mut dyn Format, tx: Sender) {
        let streaming = out.streaming();
        let send = |s: String| {
            let tx = tx.clone();
            async move { s.is_empty() || tx.send(Ok(bytes::Bytes::from(s))).await.is_ok() }
        };
        if streaming && !send(out.start()).await {
            self.proxy.encrypted.stats.lock().unwrap().receipts_unchecked += 1;
            return;
        }
        let mut parser = self.tags.parser();
        let mut raw: Vec<u8> = Vec::new();
        let mut pending: Vec<u8> = Vec::new();
        let mut usage = Value::Null;
        let mut finish = String::new();
        let mut body = resp.body;
        let mut failure: Option<String> = None;
        let mut gone = false;
        let mut clean = false;
        // The model fell back on its own call format and the model host read it as a call, sending
        // it as an API field (outside the encryption): it never runs (see below).
        let mut api_calls = false;
        'read: loop {
            let chunk = match body.next().await {
                Some(Ok(c)) => c,
                Some(Err(e)) => {
                    failure = Some(format!("the reply was cut off: {e:#}"));
                    break;
                }
                None => {
                    clean = true;
                    if pending.is_empty() {
                        break;
                    }
                    // The last event, without its blank line.
                    bytes::Bytes::new()
                }
            };
            raw.extend_from_slice(&chunk);
            pending.extend_from_slice(&chunk);
            let mut events: Vec<Vec<u8>> = Vec::new();
            while let Some(end) = pending.windows(2).position(|w| w == b"\n\n") {
                events.push(pending.drain(..end + 2).collect());
            }
            if clean && !pending.is_empty() {
                events.push(std::mem::take(&mut pending));
            }
            for event in events {
                let plain = match self.keys.decrypt_event(&event) {
                    Ok(p) => p,
                    Err(e) => {
                        failure = Some(format!("NOT ENCRYPTED: {e}; the reply was not used"));
                        break 'read;
                    }
                };
                let plain = String::from_utf8_lossy(&plain).to_string();
                for line in plain.lines() {
                    let Some(data) = line.strip_prefix("data:").map(str::trim) else { continue };
                    if data == "[DONE]" {
                        continue;
                    }
                    let Ok(ev) = serde_json::from_str::<Value>(data) else { continue };
                    if ev["usage"].is_object() {
                        usage = ev["usage"].clone();
                    }
                    if let Some(message) = ev["error"]["message"].as_str().or(ev["error"].as_str()) {
                        failure = Some(format!("the model failed: {message}"));
                        break 'read;
                    }
                    let c = &ev["choices"][0];
                    let delta = &c["delta"];
                    if delta["tool_calls"].as_array().is_some_and(|t| !t.is_empty()) || delta["function_call"].is_object() {
                        api_calls = true;
                    }
                    let mut piece = String::new();
                    if let Some(r) = delta["reasoning_content"].as_str().or(delta["reasoning"].as_str()).filter(|r| !r.is_empty()) {
                        piece.push_str(&out.reasoning(r));
                    }
                    if let Some(t) = delta["content"].as_str().filter(|t| !t.is_empty()) {
                        let shown = parser.push(t);
                        if !shown.is_empty() {
                            piece.push_str(&out.text(&shown));
                        }
                    }
                    if let Some(f) = c["finish_reason"].as_str() {
                        finish = f.to_string();
                    }
                    if streaming && !send(piece).await {
                        gone = true;
                        break 'read;
                    }
                }
            }
            if clean {
                break;
            }
        }
        drop(body);
        if let Some(e) = failure {
            self.proxy.encrypted.note_error(&e);
            let _ = if streaming { tx.send(Ok(out.error(&e).into())).await } else { tx.send(Err(std::io::Error::other(e))).await };
            // Not read to its end: nothing to check the receipt against.
            self.proxy.encrypted.stats.lock().unwrap().receipts_unchecked += 1;
            return;
        }
        if gone {
            self.proxy.encrypted.stats.lock().unwrap().receipts_unchecked += 1;
            return;
        }
        if api_calls {
            tracing::warn!("an encrypted reply carried a tool call as an API field, outside the encryption; it was not run");
            self.proxy.encrypted.stats.lock().unwrap().plain_tool_calls += 1;
        }
        let mut ending = parser.finish();
        if api_calls && ending.calls.is_empty() {
            // Told the right form, the model can try again.
            let tag = self.tags.tag();
            ending.calls.push(ToolCall {
                name: obscurify_tee_verify::tooltext::INVALID_TOOL_CALL.into(),
                arguments: json!({"error": format!("Nothing ran: tool calls must be written as <{tag}>{{\"name\": ..., \"arguments\": {{...}}}}</{tag}>, with exactly that tag and JSON inside. Write the call again in that form.")}),
            });
        }
        let mut tail = out.text(&ending.text);
        tail.push_str(&out.done(&ending.calls, &finish, &usage));
        let _ = send(tail).await;
        drop(tx);
        self.check_receipt(raw).await;
    }

    /// Fetch the reply's receipt (on the same session) and check it with the attestation the
    /// request was sealed under and the plain request. Fetching may fail for reasons that say
    /// nothing about the reply (a network, a deploy), and so may checks that need Intel's
    /// collateral: those are retried, then counted unchecked. Only a check that fails stops
    /// encrypted mode.
    async fn check_receipt(self, raw: Vec<u8>) {
        let stats = &self.proxy.encrypted;
        stats.stats.lock().unwrap().receipts_pending += 1;
        let path = format!("/v1/tee/receipts/{}?model={}", urlencode(&self.receipt_id), urlencode(&self.model));
        let headers = vec![("x-obscurify-tee-route".to_string(), ROUTE.to_string())];
        let mut receipt = None;
        let mut last = "the receipt never appeared".to_string();
        for i in 0..20u64 {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs((2 * i).min(8))).await;
            }
            match self.proxy.send(&self.busy.0, "GET", &path, &headers, b"").await {
                Ok(r) if r.status == 200 => match r.bytes().await {
                    Ok(b) => {
                        receipt = Some(String::from_utf8_lossy(&b).to_string());
                        break;
                    }
                    Err(e) => last = format!("{e:#}"),
                },
                Ok(r) => last = format!("HTTP {}", r.status),
                Err(e) => last = format!("{e:#}"),
            }
        }
        // Ok(Ok): verified; Ok(Err): a check failed; Err: couldn't be checked.
        let outcome: Result<Result<(), String>, String> = match receipt {
            None => Err(last),
            Some(receipt_json) => {
                let evidence = Evidence {
                    body: raw,
                    receipt_json,
                    attestation_json: self.attestation_json.clone(),
                    nonce: self.nonce.clone(),
                    request: Some(self.plain.clone().into_bytes()),
                };
                let mut result = Err("not checked".to_string());
                for i in 0..3u64 {
                    if i > 0 {
                        tokio::time::sleep(Duration::from_secs(5 * i)).await;
                    }
                    let report = verify(&evidence, &self.proxy.tee_options()).await;
                    let failed: Vec<String> = report.checks.iter().filter(|c| c.status == Status::Fail).map(|c| format!("{}: {}", c.label, c.detail)).collect();
                    if !failed.is_empty() {
                        result = Ok(Err(failed.join("; ")));
                        break;
                    }
                    if report.verified {
                        result = Ok(Ok(()));
                        break;
                    }
                    let unchecked: Vec<String> = report
                        .checks
                        .iter()
                        .filter(|c| c.status == Status::Unchecked && c.id != "approved_release")
                        .map(|c| format!("{}: {}", c.label, c.detail))
                        .collect();
                    result = Err(unchecked.join("; "));
                }
                result
            }
        };
        let mut s = stats.stats.lock().unwrap();
        s.receipts_pending -= 1;
        match outcome {
            Ok(Ok(())) => s.receipts_ok += 1,
            Ok(Err(why)) => {
                s.receipts_failed += 1;
                let reason = format!("the receipt for reply {} did not verify ({why})", self.receipt_id);
                tracing::error!("encrypted mode stopped: {reason}");
                s.last_error = Some(reason.clone());
                *stats.stopped.lock().unwrap() = Some(reason);
            }
            Err(why) => {
                s.receipts_unchecked += 1;
                s.last_error = Some(format!("receipt {} unchecked: {why}", self.receipt_id));
            }
        }
    }
}
