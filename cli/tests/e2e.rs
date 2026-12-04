//! End to end: reference server and the proxy, over real sockets. Buy (test money) → withdraw → open → stream → close → change,
//! then read the server's whole database and try to link.

use futures::StreamExt;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use unlinkable_inference::{Family, Wallet};
use unlinkable_inference::server::signer::{KeyStore, PassKey};
use unlinkable_inference_cli::serve::{Proxy, Settings};
use unlinkable_inference_cli::{connect, Options};

const VALUES: [i64; 10] = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000];

struct Stack {
    server: String,
    backend: Arc<unlinkable_inference_reference_server::MemoryBackend>,
}

async fn listen() -> (tokio::net::TcpListener, String) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    (l, format!("http://{addr}"))
}

async fn start_stack() -> Stack {
    // A fixed test pass key: generating one (safe primes) takes seconds.
    let pass = PassKey::from_pem(include_str!("../../reference-server/testdata/test_pass_key.pem")).unwrap();
    let dust = KeyStore::new(&unlinkable_inference::denominations::DUST_MILLICENTS, None).unwrap();
    let keys = KeyStore::new(&VALUES, None)
        .unwrap()
        .with_pass_key(pass)
        .with_dust(dust);
    let ref_server = unlinkable_inference_reference_server::build(keys, Duration::from_secs(3600));
    let backend = ref_server.backend.clone();
    let (l, server) = listen().await;
    tokio::spawn(async move {
        axum::serve(l, ref_server.router.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap()
    });
    Stack { server, backend }
}

fn temp_wallet() -> PathBuf {
    std::env::temp_dir()
        .join(format!("unlinkable-inference-e2e-{}", rand_id()))
        .join("wallet.json")
}

fn rand_id() -> String {
    unlinkable_inference::sha256_hex(format!("{:?}{:?}", Instant::now(), std::thread::current().id()))[..12].to_string()
}

async fn new_account(server: &str, cents: i64) -> String {
    new_account_with(server, cents, &[]).await
}

/// An account that can get passes for `labels`.
async fn new_account_with(server: &str, cents: i64, labels: &[&str]) -> String {
    let v: Value = reqwest::Client::new()
        .post(format!("{server}/test/accounts"))
        .json(&json!({"balance_cents": cents, "labels": labels}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["api_key"].as_str().unwrap().to_string()
}

async fn start_proxy(opts: &Options, settings: Settings) -> (Arc<Proxy>, String) {
    let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
    let client = connect(opts, &mut wallet).await.unwrap();
    let proxy = Proxy::new(client, wallet, settings, opts.clone());
    let (l, url) = listen().await;
    let p = proxy.clone();
    tokio::spawn(async move { unlinkable_inference_cli::serve::run(l, p, std::future::pending()).await.unwrap() });
    (proxy, url)
}

async fn status(proxy_url: &str) -> Value {
    reqwest::get(format!("{proxy_url}/_unlinkable/status"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Read an SSE stream, returning the concatenated data lines and how long
/// passed between the first content and the end of the stream.
async fn read_stream(resp: reqwest::Response) -> (String, Duration) {
    let mut stream = resp.bytes_stream();
    let mut text = String::new();
    let mut first: Option<Instant> = None;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        let s = String::from_utf8_lossy(&chunk).to_string();
        if first.is_none() && s.contains("echo") {
            first = Some(Instant::now());
        }
        text.push_str(&s);
    }
    (text, first.map(|f| f.elapsed()).unwrap_or_default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chat_cannot_be_tied_to_the_account_that_paid_for_it() {
    let stack = start_stack().await;
    let api_key = new_account(&stack.server, 2_000).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };

    // Withdraw $5 into the wallet.
    {
        let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
        let client = connect(&opts, &mut wallet).await.unwrap();
        assert!(wallet.pinned().is_some(), "keys are pinned on first use");
        let got = client.withdraw(&mut wallet, &api_key, 500).await.unwrap();
        assert_eq!(got, 500);
        assert_eq!(wallet.balance_cents(Family::Paid), 500);
        // Odd amounts are refused: fixed sizes only.
        assert!(client.withdraw(&mut wallet, &api_key, 300).await.is_err());
    }
    assert_eq!(stack.backend.account_balance(&api_key), Some(1_500));

    let (proxy, url) = start_proxy(
        &opts,
        Settings {
            funding_cents: 100,
            ..Settings::default()
        },
    )
    .await;
    let http = reqwest::Client::new();

    // OpenAI, streamed, slow enough to tell a stream from a buffered answer.
    let resp = http
        .post(format!("{url}/v1/chat/completions"))
        .header("authorization", "Bearer whatever-the-agent-sends")
        .json(&json!({"model": "echo-slow", "stream": true,
            "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "one two three four"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let (text, spread) = read_stream(resp).await;
    assert!(text.contains("\"content\":\"four\""), "{text}");
    assert!(text.contains("[DONE]"));
    assert!(
        spread >= Duration::from_millis(400),
        "words should arrive as they are made, not all at the end (spread {spread:?})"
    );

    // Same conversation, next turn: same session.
    let resp = http
        .post(format!("{url}/v1/chat/completions"))
        .header("authorization", "Bearer whatever-the-agent-sends")
        .json(&json!({"model": "echo", "messages": [
            {"role": "system", "content": "be brief"}, {"role": "user", "content": "one two three four"},
            {"role": "assistant", "content": "echo: one two three four"}, {"role": "user", "content": "again"}]}))
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "echo: again");
    assert_eq!(status(&url).await["sessions"].as_array().unwrap().len(), 1);

    // Anthropic Messages (Claude Code's API), streamed: a new conversation,
    // so a second session.
    let resp = http
        .post(format!("{url}/v1/messages"))
        .header("x-api-key", "claude-code")
        .header("anthropic-version", "2023-06-01")
        .json(&json!({"model": "echo", "max_tokens": 50, "stream": true,
            "messages": [{"role": "user", "content": "hello there"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let (text, _) = read_stream(resp).await;
    assert!(text.contains("event: message_stop"), "{text}");
    assert!(text.contains("there"));
    let st = status(&url).await;
    assert_eq!(st["sessions"].as_array().unwrap().len(), 2);
    assert!(st["traffic"][0]["server_sees"].as_str().unwrap().contains("session secret"));
    assert!(!st["traffic"][0]["server_sees"].as_str().unwrap().contains("claude-code"));

    // Claude Code's path has a query, and its body a fixed device id (Codex: an installation id).
    // Each conversation still gets its own session, and the ids stay on this machine.
    for text in ["first task", "second task"] {
        let plain = json!({"model": "echo", "max_tokens": 50, "messages": [{"role": "user", "content": text}]});
        let mut body = plain.clone();
        body["metadata"] = json!({"user_id": "device-1234"});
        body["client_metadata"] = json!({"x-codex-installation-id": "install-1234"});
        let resp = http
            .post(format!("{url}/v1/messages?beta=true"))
            .header("x-api-key", "claude-code")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let st = status(&url).await;
        let sent = st["traffic"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["server_sees"].as_str().unwrap().contains("/v1/messages?beta=true"))
            .unwrap();
        assert_eq!(sent["bytes_sent"], plain.to_string().len(), "the ids were sent: {sent}");
    }
    assert_eq!(status(&url).await["sessions"].as_array().unwrap().len(), 4);

    // Counting tokens for a conversation goes in that conversation's session, not one shared by all.
    http.post(format!("{url}/v1/messages/count_tokens?beta=true"))
        .header("x-api-key", "claude-code")
        .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "first task"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(status(&url).await["sessions"].as_array().unwrap().len(), 4);

    // A web page cannot spend the wallet.
    let refused = http
        .post(format!("{url}/v1/chat/completions"))
        .header("origin", "https://evil.example")
        .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "x"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);

    // A browser's favicon request is answered here and opens no session.
    let favicon = http.get(format!("{url}/favicon.ico")).send().await.unwrap();
    assert_eq!(favicon.status(), 404);
    assert_eq!(status(&url).await["sessions"].as_array().unwrap().len(), 4);

    // Close everything: change comes back to the wallet.
    proxy.close_all().await;
    let st = status(&url).await;
    let left = st["wallet"]["paid_cents"].as_i64().unwrap();
    assert!(st["sessions"].as_array().unwrap().is_empty());
    assert!(left > 400 && left < 500, "spent a little, kept the rest: {left}");
    // Exactly the tokens, never more: what left the wallet is what the
    // requests cost, rounded down to the millicent in the customer's favour.
    let wallet_mc = Wallet::open(opts.wallet_path()).unwrap().balance_millicents(Family::Paid);
    let charged_mc: i64 = stack.backend.dump()["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["spent_nano"].as_i64().unwrap() / 10_000)
        .sum();
    assert!(charged_mc > 0);
    assert_eq!(500_000 - wallet_mc, charged_mc, "the wallet paid exactly for the tokens");
    // The proxy's page shows the same total as spent (kept on this device only).
    let spending: Value = http.get(format!("{url}/_unlinkable/spending")).send().await.unwrap().json().await.unwrap();
    let shown: i64 = spending["spent"].as_array().unwrap().iter().map(|e| e["millicents"].as_i64().unwrap()).sum();
    assert_eq!(shown, charged_mc, "spent, as the proxy shows it: {spending}");

    // Now read everything the server has and try to link.
    let db = stack.backend.dump();
    let requests = db["requests"].as_array().unwrap();
    let session_requests: Vec<&Value> = requests.iter().filter(|r| r["credential"] == "session").collect();
    assert!(session_requests.len() >= 5, "{requests:?}");
    for r in &session_requests {
        assert_eq!(r["had_cookie"], false, "{r}");
    }
    for r in requests.iter().filter(|r| r["credential"] == "account") {
        assert_eq!(r["path"], "/u/withdraw", "the account key is only ever used to withdraw: {r}");
    }
    // What the server keeps from the withdrawal (hashes of what it signed)
    // shares nothing with what it keeps when vouchers are spent.
    let withdrawn: Vec<&str> = db["withdrawals"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|w| w["blinded_hashes"].as_array().unwrap().iter().map(|h| h.as_str().unwrap()))
        .collect();
    let spent: Vec<&str> = db["spent_vouchers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["hash"].as_str().unwrap())
        .collect();
    assert!(!withdrawn.is_empty() && !spent.is_empty());
    assert!(withdrawn.iter().all(|w| !spent.contains(w)));
    let dump_text = db.to_string();
    let sessions = db["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 4);
    for s in sessions {
        let keys: Vec<&String> = s.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["balance_usd", "closed_at", "family", "funded_millicents", "labels", "opened_at", "secret_hash", "spent_nano"],
            "a session row holds nothing about who opened it"
        );
    }
    // The account's token hash appears only in the account and withdrawal rows.
    let account_hash = unlinkable_inference::sha256_hex(&api_key);
    assert_eq!(dump_text.matches(&account_hash).count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_changes_its_keys_is_refused() {
    let stack = start_stack().await;
    let wallet_path = temp_wallet();
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(wallet_path.clone()),
        pins: Vec::new(),
    };
    let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
    connect(&opts, &mut wallet).await.unwrap();

    // Another server (other keys) at a new address, same wallet: as if the
    // server swapped in a key just for this user.
    let other = start_stack().await;
    let opts2 = Options {
        server: other.server.clone(),
        wallet: Some(wallet_path),
        pins: Vec::new(),
    };
    let mut wallet = Wallet::open(opts2.wallet_path()).unwrap();
    let err = match connect(&opts2, &mut wallet).await {
        Ok(_) => panic!("a different keyset must not be accepted"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("not one you pinned"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_answers_are_retried_safely_and_spent_vouchers_are_dropped() {
    let stack = start_stack().await;
    let api_key = new_account(&stack.server, 1_000).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };
    let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
    let client = connect(&opts, &mut wallet).await.unwrap();
    client.withdraw(&mut wallet, &api_key, 100).await.unwrap();
    let backup = wallet.export();

    // Spend everything in a session and close it.
    let session = client.open(&mut wallet, Family::Paid, 100).await.unwrap();
    let change = client.close(&mut wallet, &session).await.unwrap();
    assert_eq!(change, 100, "nothing used, everything back");

    // Restore the old backup: those vouchers are spent now. Opening with
    // them is refused, nothing is spent, and the wallet forgets them.
    let mut restored = Wallet::open(temp_wallet()).unwrap();
    for code in &backup {
        let v = unlinkable_inference::Voucher::parse(code).unwrap();
        restored.add(Family::Paid, [v]);
    }
    let err = client.open(&mut restored, Family::Paid, 100).await.unwrap_err();
    assert!(err.to_string().contains("no paid vouchers"), "{err}");
    assert_eq!(restored.balance_cents(Family::Paid), 0);

    // Exchange: the same total comes back as a standard set.
    let before = wallet.balance_cents(Family::Paid);
    let exchanged = client.exchange(&mut wallet, Family::Paid).await.unwrap();
    assert_eq!(exchanged, before);
    assert_eq!(wallet.balance_cents(Family::Paid), before);

    // A crash after sending close but before the answer: recover() finishes
    // it with the same blanks and the server answers the same way.
    let session = client.open(&mut wallet, Family::Paid, 100).await.unwrap();
    assert_eq!(wallet.balance_cents(Family::Paid), 0);
    let status = client.status(&session).await.unwrap();
    assert_eq!(status.balance_usd, "1.000000000");
    let recovered = client.recover(&mut wallet).await.unwrap();
    assert_eq!(recovered, 100);
    assert_eq!(wallet.balance_cents(Family::Paid), 100);
    assert!(wallet.sessions().is_empty());
}

async fn chat(url: &str, model: &str, text: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{url}/v1/chat/completions"))
        .json(&json!({"model": model, "messages": [{"role": "user", "content": text}]}))
        .send()
        .await
        .unwrap()
}

async fn present_raw(server: &str, secret: &str, pass: &unlinkable_inference::pass::Pass) -> u16 {
    reqwest::Client::new()
        .post(format!("{server}/u/sessions/pass"))
        .bearer_auth(secret)
        .json(&json!({"pass": pass.encode()}))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_gives_a_session_what_its_label_stands_for_without_naming_the_account() {
    use unlinkable_inference_reference_server::{METERED, PASSES_PER_MONTH, PLUS};
    let stack = start_stack().await;
    let key = new_account_with(&stack.server, 2_000, &[PLUS, METERED]).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };
    {
        let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
        let client = connect(&opts, &mut wallet).await.unwrap();
        client.withdraw(&mut wallet, &key, 500).await.unwrap();
        // The account is told which labels it gets and how many of each are left.
        let offered = client.pass_allowance(&key).await.unwrap();
        let period = offered.period.clone();
        let left = |a: &unlinkable_inference::protocol::PassAllowance, label: &str| {
            a.labels.iter().find(|l| l.label == label).map(|l| l.remaining)
        };
        assert_eq!((left(&offered, PLUS), left(&offered, METERED)), (Some(PASSES_PER_MONTH), Some(PASSES_PER_MONTH)));
        assert_eq!(client.get_passes(&mut wallet, &key, PLUS, &period, 3).await.unwrap(), 3);
        assert_eq!(client.get_passes(&mut wallet, &key, PLUS, &period, PASSES_PER_MONTH - 3).await.unwrap() as i64, PASSES_PER_MONTH - 3);
        // No more than the month allows, and no label the account doesn't get.
        assert!(client.get_passes(&mut wallet, &key, PLUS, &period, 1).await.is_err());
        assert!(client.get_passes(&mut wallet, &key, "gold", &period, 1).await.is_err());
        assert!(wallet.pending().is_empty(), "a refused request leaves nothing to retry");
        let offered = client.pass_allowance(&key).await.unwrap();
        assert_eq!((left(&offered, PLUS), left(&offered, METERED)), (Some(0), Some(PASSES_PER_MONTH)));
        assert_eq!(wallet.passes_of(&period, PLUS) as i64, PASSES_PER_MONTH);

        // A session opens with no pass, and shows one only when asked.
        let session = client.open(&mut wallet, Family::Paid, 50).await.unwrap();
        assert!(client.status(&session).await.unwrap().labels.is_empty());
        assert_eq!(wallet.passes_of(&period, PLUS) as i64, PASSES_PER_MONTH, "opening used none");
        let before = wallet.passes(&period);
        assert!(client.present_pass(&mut wallet, &session, PLUS).await.unwrap());
        assert_eq!(client.status(&session).await.unwrap().labels, vec![PLUS.to_string()]);
        let after = wallet.passes(&period);
        let spent: Vec<_> = before.into_iter().filter(|p| !after.contains(p)).collect();
        assert_eq!(spent.len(), 1);
        // A pass works once: on its own session again (a retry) nothing changes; on another
        // session it is refused, and the client drops it (here it was the only one).
        assert_eq!(present_raw(&stack.server, &session.secret, &spent[0]).await, 200);
        let other = client.open(&mut wallet, Family::Paid, 50).await.unwrap();
        assert_eq!(present_raw(&stack.server, &other.secret, &spent[0]).await, 409);
        let mut solo = Wallet::open(temp_wallet()).unwrap();
        solo.add_passes(spent.clone());
        assert!(!client.present_pass(&mut solo, &other, PLUS).await.unwrap());
        assert!(solo.passes(&period).is_empty(), "the spent pass was dropped");
        assert!(client.status(&other).await.unwrap().labels.is_empty());
        // A label the wallet holds nothing of.
        assert!(!client.present_pass(&mut wallet, &other, METERED).await.unwrap());
        client.close(&mut wallet, &session).await.unwrap();
        client.close(&mut wallet, &other).await.unwrap();
        assert_eq!(stack.backend.dump()["spent_passes"].as_array().unwrap().len(), 1);
        wallet.save().unwrap();
    }

    let settings = Settings { account_key: Some(key.clone()), ..Settings::default() };
    let (proxy, url) = start_proxy(&opts, settings).await;
    proxy.refill(true).await;
    // A model that needs a pass: the proxy shows one when the server asks, and the caller
    // sees only the answer.
    let resp = chat(&url, "echo-plus", "a model that needs a pass, please").await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("x-pass-required").is_none());
    // The same conversation again: the session has it already.
    assert_eq!(chat(&url, "echo-plus", "a model that needs a pass, please").await.status(), 200);
    assert_eq!(status(&url).await["wallet"]["pass_labels"][PLUS], PASSES_PER_MONTH - 2);
    // A label that runs out: each pass covers two requests, so five requests take three.
    for _ in 0..5 {
        assert_eq!(chat(&url, "echo-metered", "a metered model").await.status(), 200);
    }
    assert_eq!(status(&url).await["wallet"]["pass_labels"][METERED], PASSES_PER_MONTH - 3);
    // A conversation on a model that needs nothing shows nothing.
    assert_eq!(chat(&url, "echo", "an open model").await.status(), 200);
    proxy.close_all().await;

    let db = stack.backend.dump();
    assert_eq!(db["spent_passes"].as_array().unwrap().len(), 5);
    let mut labels: Vec<String> = db["sessions"].as_array().unwrap().iter().map(|s| s["labels"].to_string()).collect();
    labels.sort();
    assert_eq!(labels, [r#"["metered"]"#, r#"["plus"]"#, r#"["plus"]"#, "[]", "[]"], "a session row holds only the labels it showed");
    // The account row records how many passes it got, nothing about which
    // sessions used them.
    let account_hash = unlinkable_inference::sha256_hex(&key);
    assert_eq!(db.to_string().matches(&account_hash).count(), 2);
    for p in db["spent_passes"].as_array().unwrap() {
        let hash = p["hash"].as_str().unwrap();
        assert_eq!(db.to_string().matches(hash).count(), 1, "a spent pass appears nowhere else");
    }
}

/// Who gets which passes is the server's business. On a model anyone can use, an account
/// that gets every label and one that gets none look the same to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accounts_with_and_without_passes_look_the_same_until_a_pass_is_needed() {
    use unlinkable_inference::manager::Manager;
    use unlinkable_inference_reference_server::{METERED, PLUS};
    let stack = start_stack().await;
    let mut rows = Vec::new();
    for (labels, number) in [(&[PLUS, METERED][..], "1111 2222 3333 4444"), (&[][..], "5555 6666 7777 8888")] {
        let key = new_account_with(&stack.server, 500, labels).await;
        let seed = unlinkable_inference::seed::account_keys(number).unwrap().seed;
        let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
        m.api_key = Some(key);
        m.start().await.unwrap();
        let secret = m.session("chat").await.unwrap();
        assert_eq!(echo(&stack.server, &secret).await, 200);
        let hash = unlinkable_inference::sha256_hex(&secret);
        let db = stack.backend.dump();
        let mut row = db["sessions"].as_array().unwrap().iter().find(|s| s["secret_hash"] == hash.as_str()).unwrap().clone();
        for own in ["secret_hash", "opened_at"] {
            row.as_object_mut().unwrap().remove(own);
        }
        rows.push(row);
    }
    assert_eq!(rows[0], rows[1], "the two sessions differ in nothing but their secrets");
    assert!(stack.backend.dump()["spent_passes"].as_array().unwrap().is_empty(), "no pass was shown");
}

/// Settings for a test proxy: the account is asked at its start and, after that, only when a
/// request waits (in a second or two), so a test sees every contact the requests brought on.
fn waiting_settings(key: &str) -> Settings {
    Settings { account_key: Some(key.to_string()), contact_secs: (3600, 3600), wait_secs: (2, 3), fund_now: false, ..Settings::default() }
}

/// Send until the proxy stops answering 503 (the wallet refilling), sleeping as it says (it
/// tops up on its 5 s tick). Returns the answer and how many times it said to wait.
async fn until_filled(send: impl Fn() -> reqwest::RequestBuilder) -> (reqwest::Response, usize) {
    let mut waits = 0;
    loop {
        let r = send().send().await.unwrap();
        if r.status() != 503 || waits >= 12 {
            return (r, waits);
        }
        let after: u64 = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).expect("a 503 says when to try again");
        assert!(after <= 600, "{after}");
        waits += 1;
        tokio::time::sleep(Duration::from_secs(after.min(3) + 3)).await;
    }
}

/// The rule behind the whole design: nothing a conversation does makes a request with the
/// account's key, and a conversation never goes on right after one. A request with the
/// account's key never comes within `gap_ms` of a conversation's own (a chat, an open, a top-up,
/// a pass), before or after, except the first ones (the proxy or app starting) before any.
fn assert_account_never_follows_a_chat(db: &Value, gap_ms: u64) {
    let rows = db["requests"].as_array().unwrap();
    let chatty = |r: &Value| {
        let p = r["path"].as_str().unwrap();
        p.starts_with("/v1/") || p == "/u/sessions" || p == "/u/sessions/topup" || p == "/u/sessions/pass"
    };
    let at = |r: &Value| r["at_ms"].as_u64().unwrap();
    let Some(first) = rows.iter().position(chatty) else { return };
    // (`/test/` is the test itself reading balances.)
    let account: Vec<u64> = rows[first..]
        .iter()
        .filter(|r| r["credential"] == "account" && !r["path"].as_str().unwrap().starts_with("/test/"))
        .map(at)
        .collect();
    for r in rows[first..].iter().filter(|r| chatty(r)) {
        for &a in &account {
            assert!(at(r).abs_diff(a) >= gap_ms, "an account request {} ms from a conversation's: {r}", at(r).abs_diff(a));
        }
    }
}

/// A conversation that runs out while the wallet is empty waits (503 with Retry-After): the
/// account is never asked at that moment, which would tie the two together by timing. The
/// wallet is filled a random second or two later, and the request goes on. When the account
/// has nothing left, the reply gets what the session still holds, or fails and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_that_runs_dry_waits_for_the_wallet_and_never_asks_the_account_then() {
    let stack = start_stack().await;
    let key = new_account(&stack.server, 250).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: vec![],
    };
    // Each session takes the whole $1 refill, so the wallet is empty while it runs.
    let settings = Settings { funding_cents: 100, keep_cents: 50, refill_cents: 100, ..waiting_settings(&key) };
    let (proxy, url) = start_proxy(&opts, settings).await;
    for _ in 0..40 {
        if status(&url).await["wallet"]["paid_cents"] == 100 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(stack.backend.account_balance(&key), Some(150), "the proxy took $1 as it started");
    // Costs more than $1 ($2 per million characters): the session's next request gets a 402.
    let long = "x".repeat(600_000);
    let body = |more: &str| json!({"model": "echo", "messages": [
        {"role": "user", "content": long.clone()}, {"role": "user", "content": more}]});
    let http = reqwest::Client::new();
    let post = |b: Value| http.post(format!("{url}/v1/chat/completions")).json(&b);
    assert_eq!(post(body("one")).send().await.unwrap().status(), 200);
    assert_eq!(status(&url).await["wallet"]["paid_cents"], 0);
    let wait = post(body("one")).send().await.unwrap();
    assert_eq!(wait.status(), 503, "{}", wait.text().await.unwrap());
    assert_eq!(stack.backend.account_balance(&key), Some(150), "nothing taken from the account while the request waited");
    let (again, waits) = until_filled(|| post(body("one"))).await;
    assert_eq!(again.status(), 200, "{}", again.text().await.unwrap());
    assert!(waits >= 1);
    assert_eq!(stack.backend.account_balance(&key), Some(50), "$1 at the next contact");
    assert_eq!(status(&url).await["sessions"].as_array().unwrap().len(), 1, "still the same session");
    // The last 50¢, then nothing left anywhere: the reply gets what the session holds, or the
    // proxy says why it can't.
    let (last, _) = until_filled(|| post(body("one"))).await;
    assert_eq!(stack.backend.account_balance(&key), Some(0));
    assert_ne!(last.status(), 503, "an empty account isn't waited for");
    assert_account_never_follows_a_chat(&stack.backend.dump(), 900);
    proxy.close_all().await;
}

/// An app shows its balance from what the device keeps: wallet plus open sessions, less what
/// replies said they cost. No request names a session. Closing the
/// session says exactly, whatever was noted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_balance_shown_comes_from_the_device_and_ends_exact() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 500).await;
    let seed = unlinkable_inference::seed::account_keys("2222 3333 4444 5555").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    m.api_key = Some(key);
    m.start().await.unwrap();
    let all = m.spending().await.prepaid_millicents;
    assert!(all > 0);
    let secret = m.session("chat").await.unwrap();
    assert_eq!(m.spending().await.prepaid_millicents, all, "opening a session costs nothing");
    assert_eq!(echo(&stack.server, &secret).await, 200);
    m.note_cost("chat", 700);
    m.note_cost("another chat", 5_000);
    let s = m.spending().await;
    assert_eq!(s.prepaid_millicents, all - 700, "the reply's cost is off at once");
    assert_eq!(s.spent.iter().map(|e| e.millicents).sum::<i64>(), 700);
    // It survives a restart of the app.
    let saved = m.state();
    let m2 = Manager::connect(&stack.server, seed, Some(&saved)).await.unwrap();
    assert_eq!(m2.spending().await.prepaid_millicents, all - 700);
    // Closed: what the server really charged, not what was noted.
    m.policy.idle_secs = 0;
    m.tick().await;
    let charged: i64 = stack.backend.dump()["sessions"].as_array().unwrap().iter().map(|s| s["spent_nano"].as_i64().unwrap() / 10_000).sum();
    let s = m.spending().await;
    assert_eq!(s.spent.iter().map(|e| e.millicents).sum::<i64>(), charged);
    assert_eq!(s.spent.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_pass_models_that_need_one_are_refused_and_tiny_sessions_work() {
    let stack = start_stack().await;
    let key = new_account(&stack.server, 1_000).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };
    let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
    let client = connect(&opts, &mut wallet).await.unwrap();
    client.withdraw(&mut wallet, &key, 100).await.unwrap();

    // A session can hold as little as a cent.
    let tiny = client.open(&mut wallet, Family::Paid, 1).await.unwrap();
    assert_eq!(wallet.balance_cents(Family::Paid), 99);
    assert_eq!(echo(&stack.server, &tiny.secret).await, 200);
    client.close(&mut wallet, &tiny).await.unwrap();

    wallet.save().unwrap();
    drop(wallet);
    let settings = Settings { funding_cents: 20, account_key: Some(key), ..Settings::default() };
    let (_proxy, url) = start_proxy(&opts, settings).await;
    // The account gets no passes: the caller sees the server's refusal as it came.
    let refused = chat(&url, "echo-plus", "x").await;
    assert_eq!(refused.status(), 403);
    assert_eq!(refused.headers().get("x-pass-required").unwrap(), "plus");
    let body: Value = refused.json().await.unwrap();
    assert_eq!((&body["error"]["type"], &body["error"]["pass"]), (&json!("pass_required"), &json!("plus")));
    assert_eq!(chat(&url, "echo", "x").await.status(), 200);
    // A server may ask for a pass and serve the request anyway when there is none (at
    // another price, say): with none to show, the proxy sends the request once more.
    assert_eq!(chat(&url, "echo-saver", "asked once").await.status(), 200);
    let asked = stack.backend.dump()["requests"].as_array().unwrap().iter().filter(|r| r["path"] == "/v1/chat/completions").count();
    assert_eq!(asked, 1 + 2 + 1 + 2, "the tiny session; echo-plus: refused, and again; echo; echo-saver: asked, then served");
}

/// A wallet that holds only a few cents, with no account to top it up, spends them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_few_cents_in_the_wallet_can_be_spent() {
    let stack = start_stack().await;
    let key = new_account(&stack.server, 1_000).await;
    let opts = Options { server: stack.server.clone(), wallet: Some(temp_wallet()), pins: Vec::new() };
    {
        let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
        let client = connect(&opts, &mut wallet).await.unwrap();
        client.withdraw(&mut wallet, &key, 9).await.unwrap();
        assert_eq!(wallet.balance_cents(Family::Paid), 9);
        wallet.save().unwrap();
    }
    let (proxy, url) = start_proxy(&opts, Settings::default()).await;
    assert_eq!(chat(&url, "echo", "a few cents in the wallet").await.status(), 200);
    proxy.close_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_customer_just_uses_their_key_and_the_server_never_sees_it_with_a_chat() {
    let stack = start_stack().await;
    let key = new_account_with(&stack.server, 2_000, &["plus"]).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };
    // Empty wallet, no setup: the client sends its usual key, as it would to
    // the API directly.
    // The key is learned from that request, and the wallet is filled from the account at once:
    // the request is served without waiting (Settings::fund_now, the default).
    let settings = Settings {
        account_key_prefix: "sk-test_".into(),
        contact_secs: (3600, 3600),
        ..Settings::default()
    };
    let (_proxy, url) = start_proxy(&opts, settings).await;
    let http = reqwest::Client::new();
    let (resp, waits) = until_filled(|| {
        http.post(format!("{url}/v1/chat/completions"))
            .header("authorization", format!("Bearer {key}"))
            .json(&json!({"model": "echo-plus", "messages": [{"role": "user", "content": "hello"}]}))
    })
    .await;
    assert_eq!(resp.status(), 200, "the model that needs a pass works, with nothing set up");
    assert_eq!(waits, 0, "the first request didn't wait");
    let st = status(&url).await;
    assert!(st["wallet"]["paid_cents"].as_i64().unwrap() > 0, "{st}");
    assert!(st["wallet"]["passes"].as_i64().unwrap() > 0);
    assert_eq!(stack.backend.account_balance(&key), Some(1_500), "one $5 top-up");

    let db = stack.backend.dump();
    for r in db["requests"].as_array().unwrap() {
        if r["credential"] == "account" {
            assert!(
                r["path"].as_str().unwrap().starts_with("/u/withdraw")
                    || r["path"].as_str().unwrap().starts_with("/u/passes"),
                "the account key only moves money and fetches passes: {r}"
            );
        }
        if r["path"].as_str().unwrap().starts_with("/v1/") {
            assert_eq!(r["credential"], "session", "{r}");
        }
    }
}

/// Claude Code without a base URL change: `unlinkable-inference mcp` runs as one of the
/// agent's MCP servers, `unlinkable-inference key` is its apiKeyHelper, and the agent
/// sends the session secret straight to the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_attaches_the_mcp_server_and_talks_to_the_server_with_a_session_secret() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let stack = start_stack().await;
    let key = new_account_with(&stack.server, 2_000, &["plus"]).await;
    let wallet = temp_wallet();
    let listen = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let bin = env!("CARGO_BIN_EXE_unlinkable-inference");
    let mut mcp = tokio::process::Command::new(bin)
        .args(["mcp", "--listen", &listen, "--api-key", &key])
        .env("UNLINKABLE_SERVER", &stack.server)
        .env("UNLINKABLE_WALLET", &wallet)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // The agent's MCP handshake: no tools.
    let mut stdin = mcp.stdin.take().unwrap();
    let mut lines = tokio::io::BufReader::new(mcp.stdout.take().unwrap()).lines();
    for msg in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ] {
        stdin.write_all(format!("{msg}\n").as_bytes()).await.unwrap();
    }
    let init: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "unlinkable-inference");
    let tools: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(tools["result"]["tools"], json!([]));

    let get_key = || async {
        let out = tokio::process::Command::new(bin)
            .args(["key", "--listen", &listen])
            .output()
            .await
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let secret = get_key().await;
    assert!(secret.starts_with(unlinkable_inference::SESSION_SECRET_PREFIX), "{secret}");

    let http = reqwest::Client::new();
    // Nothing stands between the agent and the server to answer a request for a pass, so the
    // helper session showed one of each label the account gets when it opened.
    let resp = http
        .post(format!("{}/v1/chat/completions", stack.server))
        .bearer_auth(&secret)
        .json(&json!({"model": "echo-plus", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // Straight to the server, no proxy in the way. 150k characters cost 30¢
    // of the session's 50¢.
    let resp = http
        .post(format!("{}/v1/chat/completions", stack.server))
        .bearer_auth(&secret)
        .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "x".repeat(150_000)}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let balance = || async {
        let st: Value = http
            .get(format!("{}/u/sessions/current", stack.server))
            .bearer_auth(&secret)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        unlinkable_inference::net::usd_to_cents_floor(st["balance_usd"].as_str().unwrap())
    };
    assert!(balance().await < 50);
    // The MCP server sees the balance drop and tops the session up before a
    // request runs short.
    let deadline = Instant::now() + Duration::from_secs(20);
    while balance().await < 50 {
        assert!(Instant::now() < deadline, "the session was never topped up");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(get_key().await, secret, "the same session until it goes idle");

    // The agent exits: the session closes and its change is back in the wallet.
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(30), mcp.wait()).await.unwrap().unwrap();
    assert!(status.success());
    let w = Wallet::open(wallet).unwrap();
    assert!(w.sessions().is_empty(), "no session left open");
    assert!(w.balance_cents(Family::Paid) > 0);

    let db = stack.backend.dump();
    assert!(db["sessions"].as_array().unwrap().iter().all(|s| !s["closed_at"].is_null()));
    for r in db["requests"].as_array().unwrap() {
        if r["path"].as_str().unwrap().starts_with("/v1/") {
            assert_eq!(r["credential"], "session", "{r}");
        }
        if r["credential"] == "account" {
            let path = r["path"].as_str().unwrap();
            assert!(path.starts_with("/u/withdraw") || path.starts_with("/u/passes"), "{r}");
        }
    }
}

/// Tor Browser closing, a lost phone: a seeded wallet is rebuilt from the
/// account number alone, to the millicent, and records the device has
/// finished with are deleted from the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_loses_everything_gets_it_all_back_from_the_account_number() {
    use unlinkable_inference::net::{Client, Session, Transport};
    let stack = start_stack().await;
    // The dead device's open session counts as abandoned at once (normally after 15 quiet minutes).
    stack.backend.set_unclaimed_after(Duration::ZERO);
    let key = new_account_with(&stack.server, 2_000, &["plus"]).await;
    let period = unlinkable_inference::pass::current_period();
    let keys = unlinkable_inference::seed::account_keys("4821 0937 5512 8846").unwrap();
    let keyset = Transport::new(&stack.server).fetch_keyset().await.unwrap();
    let client = || Client::new(Transport::new(&stack.server), keyset.clone()).with_seed(keys.seed.clone());
    let a = client();
    let mut wallet = Wallet::in_memory();

    a.withdraw(&mut wallet, &key, 100).await.unwrap();
    assert_eq!(a.get_passes(&mut wallet, &key, "plus", &period, 3).await.unwrap(), 3);
    let chat = |secret: String| {
        let server = stack.server.clone();
        async move {
            let r = reqwest::Client::new()
                .post(format!("{server}/v1/chat/completions"))
                .bearer_auth(secret)
                .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "x".repeat(20_000)}]}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }
    };
    // One session used and closed (its change is in the wallet), one used
    // and left open: the device dies before it can close it.
    let s1 = a.open(&mut wallet, Family::Paid, 50).await.unwrap();
    assert!(a.present_pass(&mut wallet, &s1, "plus").await.unwrap());
    chat(s1.secret.clone()).await;
    a.close(&mut wallet, &s1).await.unwrap();
    let s2 = a.open(&mut wallet, Family::Paid, 50).await.unwrap();
    assert!(a.present_pass(&mut wallet, &s2, "plus").await.unwrap());
    chat(s2.secret.clone()).await;
    let left_in_s2 = {
        let st = a.status(&s2).await.unwrap();
        // Close rounds up to the next millicent.
        let (whole, frac) = st.balance_usd.split_once('.').unwrap();
        let frac = format!("{frac:0<8}");
        let nano: i64 = whole.parse::<i64>().unwrap() * 100_000_000 + frac[..8].parse::<i64>().unwrap();
        (nano + 999) / 1000
    };
    let had = wallet.balance_millicents(Family::Paid) + left_in_s2;
    let passes_had = wallet.passes(&period).len();
    assert_eq!(passes_had, 1, "two of three passes went into sessions");
    drop(wallet);

    // A new device: nothing but the account number (and the key it gives).
    let b = client();
    let mut fresh = Wallet::in_memory();
    b.restore(&mut fresh, Some(&key)).await.unwrap();
    assert_eq!(fresh.balance_millicents(Family::Paid), had, "every millicent is back");
    assert_eq!(fresh.passes_of(&period, "plus"), passes_had);
    assert!(b.status(&Session { secret: s2.secret.clone(), family: Family::Paid }).await.unwrap().closed);
    // Restoring again finds nothing new.
    b.restore(&mut fresh, Some(&key)).await.unwrap();
    assert_eq!(fresh.balance_millicents(Family::Paid), had);

    // Once everything the withdrawal and the sessions gave is spent, the server forgets them;
    // only the session whose change is still held stays.
    b.flush_done(&mut fresh, Some(&key)).await.unwrap();
    assert_eq!(stack.backend.dump()["sessions"].as_array().unwrap().len(), 2);
    let s3 = b.open(&mut fresh, Family::Paid, had / 1000 + 1).await.unwrap();
    assert_eq!(fresh.vouchers().iter().filter(|h| !h.voucher.dust).count(), 0, "everything went into s3");
    b.close(&mut fresh, &s3).await.unwrap();
    b.flush_done(&mut fresh, Some(&key)).await.unwrap();
    let db = stack.backend.dump();
    assert!(db["issued"].as_array().unwrap().iter().all(|i| i["kind"] == "pass"), "{}", db["issued"]);
    let hashes: Vec<&str> = db["sessions"].as_array().unwrap().iter().map(|s| s["secret_hash"].as_str().unwrap()).collect();
    assert_eq!(hashes, vec![unlinkable_inference::sha256_hex(&s3.secret)], "only the session whose change is still held");
}

/// A conversation whose reply the server holds keeps its session while it may still be read, but
/// its idle time isn't renewed by other conversations looking for change: once it has been quiet
/// for `idle_secs` it closes and its money comes back, however many new chats came meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_reply_keeps_its_session_only_until_it_goes_idle() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 20).await;
    let seed = unlinkable_inference::seed::account_keys("7730 1945 2286 0419").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(key);
    m.start().await.unwrap();
    let had = m.summary().0;
    assert!(had > 0, "topped up at start");
    // All of it goes into one conversation's session, and the account is out of reach from here on.
    m.policy.funding_cents = had;
    m.api_key = None;
    let a = m.session("chat-a").await.unwrap();
    assert_eq!(m.summary().0, 0, "the wallet is empty");
    m.note_reply("reply-1", &a);
    let open = |m: &Manager| m.wallet().sessions().iter().any(|s| s.secret == a);

    // Quiet for a while; new conversations look for change, and the held reply keeps its session.
    tokio::time::sleep(Duration::from_secs(3)).await;
    m.policy.quiet_secs = 2;
    m.policy.funding_cents = 10;
    let _ = m.session("chat-b").await;
    let _ = m.session("chat-c").await;
    assert!(open(&m), "a held reply's session isn't taken for change");

    // Idle past `idle_secs` since it was last used: it closes, and its money is back in the wallet.
    m.policy.idle_secs = 3;
    m.tick().await;
    assert!(!open(&m), "a quiet session with a held reply still closes once idle");
    assert!(m.summary().0 > 0, "and its change is in the wallet again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_using_the_manager_gives_each_conversation_its_own_session_and_loses_nothing() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 2_000).await;
    let seed = unlinkable_inference::seed::account_keys("7730 1945 2286 0413").unwrap().seed;
    let chat = |secret: String| {
        let server = stack.server.clone();
        async move {
            reqwest::Client::new()
                .post(format!("{server}/v1/chat/completions"))
                .bearer_auth(secret)
                .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "x".repeat(20_000)}]}))
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    assert!(m.summary().0 >= 50, "topped up at start");
    let a = m.session("chat-a").await.unwrap();
    let b = m.session("chat-b").await.unwrap();
    assert_ne!(a, b, "one session per conversation");
    assert_eq!(m.session("chat-a").await.unwrap(), a, "and it stays with the conversation");
    assert_eq!(chat(a.clone()).await, 200);
    assert_eq!(chat(b.clone()).await, 200);

    // Saved state carries on in a restarted app: same conversation, same session.
    let saved = m.state();
    drop(m);
    let mut m = Manager::connect(&stack.server, seed.clone(), Some(&saved)).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    assert_eq!(m.session("chat-a").await.unwrap(), a);

    // What the chats cost shows while their sessions are still open...
    let charged = || -> i64 {
        stack.backend.dump()["sessions"].as_array().unwrap().iter().map(|s| s["spent_nano"].as_i64().unwrap() / 10_000).sum()
    };
    m.note_cost("chat-a", 300);
    m.note_cost("chat-b", 400);
    let live = m.spending().await.spent;
    assert_eq!(live.len(), 2, "both conversations' sessions: {live:?}");
    assert_eq!(live.iter().map(|e| e.millicents).sum::<i64>(), 700, "what their replies said");

    // Quiet conversations are closed for their change.
    m.policy.idle_secs = 0;
    m.tick().await;
    let db = stack.backend.dump();
    assert!(db["sessions"].as_array().unwrap().iter().all(|s| !s["closed_at"].is_null()), "{}", db["sessions"]);
    // ...and stays on this device once they close: what was paid in minus the change.
    let log = m.wallet().spending().to_vec();
    assert_eq!(log.len(), 2, "{log:?}");
    assert_eq!(log.iter().map(|e| e.millicents).sum::<i64>(), charged(), "the log matches what the server charged");
    let after = m.spending().await;
    assert_eq!(after.spent.len(), 2, "closed sessions are not counted twice");
    assert_eq!(after.prepaid_millicents, m.wallet().balance_millicents(Family::Paid));
    let saved = m.state();
    assert!(saved.contains("\"spending\""), "the log is saved with the wallet");

    // A new device with nothing saved ends up with the same money.
    let had = m.wallet().balance_millicents(Family::Paid);
    let mut fresh = Manager::connect(&stack.server, seed, None).await.unwrap();
    fresh.api_key = Some(key);
    fresh.policy.keep_cents = 0; // no top-up, to compare
    fresh.start().await.unwrap();
    assert_eq!(fresh.wallet().balance_millicents(Family::Paid), had);
    two_devices_never_share_a_session(&stack.server, &new_account(&stack.server, 2_000).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn when_what_the_account_gets_changes_every_device_follows() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 2_000).await;
    let seed = unlinkable_inference::seed::account_keys("5512 0937 6648 2201").unwrap().seed;
    let period = unlinkable_inference::pass::current_period();
    let plus_chat = |secret: String| {
        let server = stack.server.clone();
        async move {
            let r = reqwest::Client::new()
                .post(format!("{server}/v1/chat/completions"))
                .bearer_auth(secret)
                .json(&json!({"model": "echo-plus", "messages": [{"role": "user", "content": "hi"}]}))
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.headers().get("x-pass-required").map(|v| v.to_str().unwrap().to_string()))
        }
    };
    let need = Some("plus".to_string());
    let account_requests = |stack: &Stack| {
        stack.backend.dump()["requests"].as_array().unwrap().iter().filter(|r| r["credential"] == "account").count()
    };
    let small = |m: &mut Manager| {
        m.api_key = Some(key.clone());
        m.policy.keep_passes = 2;
        m.policy.pass_batch = 4;
    };

    // The account gets no passes: the wallet stocks none, and the model that needs one is
    // refused. Asking again and again doesn't keep asking the account.
    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    small(&mut m);
    m.start().await.unwrap();
    assert!(!m.wallet().vouchers().is_empty() && m.summary().1 == 0);
    let s = m.session("chat-a").await.unwrap();
    assert_eq!(plus_chat(s.clone()).await, (403, need.clone()));
    assert!(!m.needs_pass(&s, "plus").await.unwrap(), "the account has none to give: show the error");
    let asked = account_requests(&stack);
    assert!(!m.needs_pass(&s, "plus").await.unwrap());
    assert_eq!(account_requests(&stack), asked, "the account isn't asked about a label a conversation needs");

    // Billing gives the account the label (an upgrade).
    stack.backend.set_labels(&key, &["plus"]);

    // A new device stocks the label at start, and shows a pass when its conversation is
    // asked for one.
    let mut phone = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    small(&mut phone);
    phone.start().await.unwrap();
    assert_eq!(phone.wallet().passes_of(&period, "plus"), 4);
    let p = phone.session("chat-c").await.unwrap();
    assert_eq!(plus_chat(p.clone()).await, (403, need.clone()));
    assert!(phone.needs_pass(&p, "plus").await.unwrap());
    assert_eq!(plus_chat(p.clone()).await.0, 200);
    assert_eq!(phone.wallet().passes_of(&period, "plus"), 3);

    // The first device still believes the account gets nothing (it was told so at its last
    // contact): its conversation is told no at once, never by asking the account right then.
    // The upgrade is a moment of the account's own: the app says so, the account is asked, and
    // the same session gets a pass. Nothing was closed or reopened.
    assert_eq!(plus_chat(s.clone()).await, (403, need.clone()));
    let asked = account_requests(&stack);
    assert!(!m.needs_pass(&s, "plus").await.unwrap(), "not offered at the last contact: no");
    assert_eq!(account_requests(&stack), asked, "the account wasn't asked");
    m.money_added().await;
    assert!(m.needs_pass(&s, "plus").await.unwrap(), "the account gets the label now: retry");
    assert_eq!(m.session("chat-a").await.unwrap(), s, "the conversation keeps its session");
    assert_eq!(plus_chat(s.clone()).await.0, 200);
    // Its other conversations have passes waiting.
    let s3 = m.session("chat-b").await.unwrap();
    assert!(m.needs_pass(&s3, "plus").await.unwrap());
    assert_eq!(plus_chat(s3).await.0, 200);

    // A label used up for the month: sessions asked for it are told no without a word to the
    // account (its request, right before the session's next one, would tie the two together).
    {
        let spender = new_account_with(&stack.server, 500, &["metered"]).await;
        let seed = unlinkable_inference::seed::account_keys("7001 0937 6648 2201").unwrap().seed;
        let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
        m.api_key = Some(spender);
        m.policy.pass_batch = 100;
        m.start().await.unwrap();
        let all = unlinkable_inference_reference_server::PASSES_PER_MONTH as usize;
        assert_eq!(m.wallet().passes_of(&period, "metered"), all, "the whole month's allowance");
        let first = m.session("spender-0").await.unwrap();
        for _ in 0..all {
            assert!(m.needs_pass(&first, "metered").await.unwrap());
        }
        let before = account_requests(&stack);
        for i in 1..4 {
            let s = m.session(&format!("spender-{i}")).await.unwrap();
            assert!(!m.needs_pass(&s, "metered").await.unwrap(), "none left this month");
        }
        assert_eq!(account_requests(&stack), before, "the account heard nothing when its sessions were refused");
    }

    // The label is taken away again (a downgrade): the wallet stops stocking it, and the
    // passes already held work until the month ends.
    stack.backend.set_labels(&key, &[]);
    let held = phone.wallet().passes_of(&period, "plus");
    assert!(held > 0);
    phone.policy.labels_every_secs = 0;
    phone.policy.keep_passes = 10;
    phone.tick().await;
    assert_eq!(phone.wallet().passes_of(&period, "plus"), held, "no more are fetched");
    let p2 = phone.session("chat-d").await.unwrap();
    assert!(phone.needs_pass(&p2, "plus").await.unwrap());
    assert_eq!(plus_chat(p2).await.0, 200);
}

/// 0.1 clients said `tier` where 0.2 says `label`, in what they send and in what they save.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_from_0_1_and_its_saved_wallet_still_work() {
    use unlinkable_inference::manager::Manager;
    use unlinkable_inference::net::{Client, Transport};
    use unlinkable_inference::pass::PassBlank;
    let stack = start_stack().await;
    let key = new_account_with(&stack.server, 2_000, &["plus"]).await;
    let keys = unlinkable_inference::seed::account_keys("9001 0937 6648 2201").unwrap();
    let period = unlinkable_inference::pass::current_period();
    let keyset = Transport::new(&stack.server).fetch_keyset().await.unwrap();
    let http = reqwest::Client::new();

    // What a 0.1 client sends for passes, and what it needs back.
    let nonce = "0123456789abcdef0123456789abcdef";
    let blanks: Vec<PassBlank> = (0..2)
        .map(|j| PassBlank::seeded(&keyset, "plus", &period, &keys.seed, format!("passes:{nonce}").as_bytes(), j).unwrap())
        .collect();
    let blinded: Vec<String> = blanks.iter().map(|b| unlinkable_inference::b64(&b.blinded)).collect();
    let answer: Value = http
        .post(format!("{}/u/passes", stack.server))
        .bearer_auth(&key)
        .json(&json!({"tier": "plus", "period": period, "blinded": blinded, "nonce": nonce}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(answer["tier"], "plus", "{answer}");
    let old_pass = blanks[0].finish(&keyset, &unlinkable_inference::unb64(answer["blind_signatures"][0].as_str().unwrap()).unwrap()).unwrap();
    // It opens a session with a pass, as 0.1 did for every session.
    let secret = unlinkable_inference::new_session_secret();
    let mut wallet = Wallet::in_memory();
    let client = Client::new(Transport::new(&stack.server), keyset.clone()).with_seed(keys.seed.clone());
    client.withdraw(&mut wallet, &key, 100).await.unwrap();
    let vouchers: Vec<String> = wallet.take(Family::Paid, 10).iter().map(|v| v.encode()).collect();
    let opened = http
        .post(format!("{}/u/sessions", stack.server))
        .json(&json!({"vouchers": vouchers, "secret_hash": unlinkable_inference::sha256_hex(&secret), "pass": old_pass.encode()}))
        .send()
        .await
        .unwrap();
    assert_eq!(opened.status(), 200);
    let r = http
        .post(format!("{}/v1/chat/completions", stack.server))
        .bearer_auth(&secret)
        .json(&json!({"model": "echo-plus", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // Its record is kept under the kind it rebuilds from; a 0.2 client's under one it skips,
    // so neither breaks the other's rebuild. A 0.2 client reads both.
    let mut m = Manager::connect(&stack.server, keys.seed.clone(), None).await.unwrap();
    m.api_key = Some(key.clone());
    m.policy.keep_passes = 2;
    m.policy.pass_batch = 2;
    m.start().await.unwrap();
    let kinds: Vec<String> = stack.backend.dump()["issued"].as_array().unwrap().iter().map(|i| i["kind"].as_str().unwrap().to_string()).collect();
    assert!(kinds.contains(&"passes".to_string()) && kinds.contains(&"pass".to_string()), "{kinds:?}");
    assert_eq!(m.wallet().passes_of(&period, "plus"), 3, "the 0.1 device's unused pass, and two of its own");

    // A wallet saved by 0.1 (passes carry `tier`) opens in 0.2 with its passes.
    let saved = m.state();
    assert!(saved.contains("\"label\":\"plus\""));
    let old_state = saved.replace("\"label\":\"plus\"", "\"tier\":\"plus\"");
    let mut again = Manager::connect(&stack.server, keys.seed, Some(&old_state)).await.unwrap();
    again.api_key = Some(key);
    assert_eq!(again.wallet().passes_of(&period, "plus"), 3);
    let s = again.session("chat").await.unwrap();
    assert!(again.needs_pass(&s, "plus").await.unwrap());
}

/// Two devices on one account opening many sessions in the same minute pick
/// some of the same secrets (64 a minute); the server refuses the second
/// (`secret_taken`) and it picks again, so none is shared and nothing is lost.
async fn two_devices_never_share_a_session(server: &str, key: &str) {
    use unlinkable_inference::manager::Manager;
    let seed = unlinkable_inference::seed::account_keys("1188 6021 4459 3307").unwrap().seed;
    let mut phone = Manager::connect(server, seed.clone(), None).await.unwrap();
    let mut laptop = Manager::connect(server, seed, None).await.unwrap();
    let mut secrets = std::collections::HashSet::new();
    for m in [&mut phone, &mut laptop] {
        m.api_key = Some(key.to_string());
        m.policy.funding_cents = 10;
        m.policy.refill_cents = 500; // a fixed withdrawal size
        // Both spend one shared wallet, filled when they start (a moment of the account's own).
        m.policy.share_every_secs = 0;
    }
    phone.start().await.unwrap();
    laptop.start().await.unwrap();
    for i in 0..20 {
        for m in [&mut phone, &mut laptop] {
            let s = m.session(&format!("chat-{i}")).await.unwrap();
            assert!(secrets.insert(s), "a secret was handed out twice");
        }
    }
    let held = |m: &Manager| m.wallet().balance_millicents(Family::Paid);
    for m in [&mut phone, &mut laptop] {
        let before = held(m);
        m.policy.idle_secs = 0;
        m.policy.keep_cents = 0;
        m.tick().await;
        // Sessions are funded with whole vouchers (50¢ pieces), at least 10¢ each.
        assert!(held(m) >= before + 20 * 10_000, "every unused session's money comes back");
        assert!(m.wallet().sessions().is_empty());
    }
}

/// The same against a real server (spends nothing for good: every session closes unused):
///   UNLINKABLE_SERVER=http://127.0.0.1:8230 UNLINKABLE_KEY=sk-obs1_… cargo test -p unlinkable-inference-cli --test e2e -- --ignored
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn against_a_real_server_two_devices_never_share_a_session() {
    let server = std::env::var("UNLINKABLE_SERVER").expect("UNLINKABLE_SERVER");
    let key = std::env::var("UNLINKABLE_KEY").expect("UNLINKABLE_KEY");
    two_devices_never_share_a_session(&server, &key).await;
}


async fn echo(server: &str, secret: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{server}/v1/chat/completions"))
        .bearer_auth(secret)
        .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "x".repeat(20_000)}]}))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn balance_cents(server: &str, key: &str) -> i64 {
    let v: Value = reqwest::Client::new().get(format!("{server}/test/account")).bearer_auth(key).send().await.unwrap().json().await.unwrap();
    v["balance_cents"].as_i64().unwrap()
}

fn withdraw_requests(stack: &Stack) -> usize {
    stack.backend.dump()["requests"].as_array().unwrap().iter().filter(|r| r["path"] == "/u/withdraw").count()
}

/// The wallet belongs to the account, not the device: a second device spends what the first
/// withdrew, collects the change of a session the first closed, and never closes one the first
/// is still using. When the shared wallet runs dry the account's last cents (under $1) are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_on_one_account_share_one_wallet() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 150).await;
    let seed = unlinkable_inference::seed::account_keys("2207 6634 9015 4482").unwrap().seed;
    let device = || async {
        let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
        m.api_key = Some(key.clone());
        m.policy.keep_cents = 50;
        m.policy.refill_cents = 100;
        m
    };

    // The browser starts first and takes $1 from the account; 50¢ stay.
    let mut browser = device().await;
    browser.start().await.unwrap();
    assert_eq!(browser.wallet().balance_cents(Family::Paid), 100);
    assert_eq!(balance_cents(&stack.server, &key).await, 50);
    let b1 = browser.session("browser-chat").await.unwrap();
    assert_eq!(echo(&stack.server, &b1).await, 200);

    // The phone starts with nothing of its own: it finds the browser's withdrawal, without
    // taking more from the account, and leaves the browser's open session alone.
    let mut phone = device().await;
    phone.start().await.unwrap();
    assert!(phone.wallet().balance_cents(Family::Paid) >= 50, "the phone sees what the browser holds");
    assert_eq!(balance_cents(&stack.server, &key).await, 50, "nothing more taken from the account");
    let p1 = phone.session("phone-chat").await.unwrap();
    assert_eq!(echo(&stack.server, &p1).await, 200, "the phone chats on the shared wallet");
    assert_eq!(echo(&stack.server, &b1).await, 200, "the browser's session was never closed");

    // Another conversation on the browser: sessions start small, so the shared dollar still
    // covers it, with nothing more from the account.
    let b2 = browser.session("browser-chat-2").await.unwrap();
    assert_eq!(echo(&stack.server, &b2).await, 200);
    assert_eq!(balance_cents(&stack.server, &key).await, 50, "the shared wallet covered it");

    // The browser goes quiet and closes its sessions: their change is the phone's to spend too.
    browser.policy.idle_secs = 0;
    browser.policy.keep_cents = 0;
    let held_before: Vec<String> = browser.wallet().vouchers().iter().map(|h| h.voucher.encode()).collect();
    browser.tick().await;
    let change: Vec<String> = browser
        .wallet()
        .vouchers()
        .iter()
        .map(|h| h.voucher.encode())
        .filter(|c| !held_before.contains(c))
        .collect();
    assert!(!change.is_empty(), "the browser got change back");
    phone.policy.idle_secs = 0;
    phone.policy.keep_cents = 0;
    phone.tick().await; // closes the phone's own session for its change
    phone.policy.keep_cents = 10_000; // low: look in the shared wallet
    phone.policy.share_every_secs = 0;
    phone.refill().await;
    let held: Vec<String> = phone.wallet().vouchers().iter().map(|h| h.voucher.encode()).collect();
    let missing = change.iter().filter(|c| !held.contains(c)).count();
    assert_eq!(missing, 0, "the browser's change is the phone's to spend too ({missing} of {} missing)", change.len());
}

/// No balance is stranded: 73¢ and 7¢ are spent privately, taken in fixed sizes (50¢, 20¢, 10¢,
/// 5¢, 2¢, 1¢) at separate contacts, so no withdrawal's amount matches what one session spends.
/// An empty account isn't asked again on every tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_cent_of_a_small_balance_is_spent_privately() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 73).await;
    let seed = unlinkable_inference::seed::account_keys("6650 1123 8094 2271").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    assert_eq!(m.wallet().balance_cents(Family::Paid), 50, "50¢ first");
    for _ in 0..3 {
        m.refill().await;
    }
    assert_eq!(m.wallet().balance_cents(Family::Paid), 73, "then 20¢, 2¢ and 1¢: all 73¢ moved");
    assert_eq!(balance_cents(&stack.server, &key).await, 0);
    let s = m.session("chat").await.unwrap();
    assert_eq!(echo(&stack.server, &s).await, 200);

    let key = new_account(&stack.server, 7).await;
    let seed = unlinkable_inference::seed::account_keys("3381 0067 5529 4410").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    m.refill().await;
    assert_eq!(m.wallet().balance_cents(Family::Paid), 7, "7¢ move too, as 5¢ and 2¢");
    assert_eq!(balance_cents(&stack.server, &key).await, 0);
    let s = m.session("chat").await.unwrap();
    assert_eq!(echo(&stack.server, &s).await, 200);
    m.tick().await;
    let asked = withdraw_requests(&stack);
    let looked = |stack: &Stack| stack.backend.dump()["requests"].as_array().unwrap().iter().filter(|r| r["path"] == "/u/issued").count();
    let looks = looked(&stack);
    for _ in 0..5 {
        m.tick().await;
    }
    assert_eq!(withdraw_requests(&stack), asked, "a refusal isn't repeated every tick");
    assert!(looked(&stack) <= looks + 1, "an idle device on an empty account doesn't keep searching the shared wallet");
    // A reload keeps the back-off too.
    let saved = m.state();
    let mut again = Manager::connect(&stack.server, seed, Some(&saved)).await.unwrap();
    again.api_key = Some(key);
    again.tick().await;
    assert_eq!(withdraw_requests(&stack), asked);
}

/// An account with no money at all: a conversation opens with one of its passes, which says
/// nothing of which account it is, and uses what costs nothing. It stays open while it is quiet,
/// one pass for all of it; what costs money is refused; and money added later goes into the same
/// session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_with_no_money_chats_on_free_models_by_pass() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account_with(&stack.server, 0, &["metered"]).await;
    let seed = unlinkable_inference::seed::account_keys("7204 5518 3360 9127").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    let s = m.session("chat").await.unwrap();
    let ask = |s: String, model: &'static str| {
        let url = format!("{}/v1/chat/completions", stack.server);
        async move {
            let body = json!({"model": model, "messages": [{"role": "user", "content": "hi"}]});
            reqwest::Client::new().post(url).bearer_auth(s).json(&body).send().await.unwrap().status().as_u16()
        }
    };
    assert_eq!(ask(s.clone(), "echo-free").await, 200);
    assert_eq!(ask(s.clone(), "echo").await, 402, "what costs money is refused");
    assert!(m.ran_out(&s, 0).await.is_err(), "nothing to add");
    // Quiet for longer than a paid session stays open: still the same session.
    m.policy.idle_secs = 0;
    m.policy.quiet_secs = 0;
    m.tick().await;
    assert_eq!(m.session("chat").await.unwrap(), s);
    assert_ne!(m.session("other").await.unwrap(), s, "another conversation has its own");
    // Nothing of the account is on the sessions.
    let dump = stack.backend.dump();
    assert!(!dump["sessions"].to_string().contains(&unlinkable_inference::sha256_hex(&key)));
    // Money arrives some other way: the next request that needs it finds it at once
    // (Policy::fund_now), and the conversation goes on.
    stack.backend.add_balance(&key, 5);
    m.ran_out(&s, 0).await.unwrap();
    assert_eq!(ask(s.clone(), "echo").await, 200);

    // Without passes there is no session at all.
    let none = new_account(&stack.server, 0).await;
    let seed = unlinkable_inference::seed::account_keys("1190 4427 8853 6602").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(none);
    m.start().await.unwrap();
    assert!(m.session("chat").await.is_err());
    assert!(m.account_note().is_some_and(|n| !n.is_empty()), "what the account said, for the app to show");

    // The proxy does the same.
    let key = new_account_with(&stack.server, 0, &["metered"]).await;
    let opts = Options { server: stack.server.clone(), wallet: Some(temp_wallet()), pins: Vec::new() };
    let (proxy, url) = start_proxy(&opts, Settings { account_key: Some(key), ..Settings::default() }).await;
    proxy.refill(true).await;
    assert_eq!(chat(&url, "echo-free", "free").await.status(), 200);
    assert_eq!(chat(&url, "echo", "paid").await.status(), 402);
    proxy.close_all().await;
}

/// A refused request costs the server no signatures, and a repeated one gets the answer it got.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_signed_for_a_request_that_is_refused() {
    use unlinkable_inference::blank::Blank;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 100).await;
    let mut wallet = Wallet::in_memory();
    let opts = Options { server: stack.server.clone(), wallet: Some(temp_wallet()), pins: Vec::new() };
    let client = connect(&opts, &mut wallet).await.unwrap();
    let blanks = Blank::many(&client.keyset, Family::Paid, &[50, 50]).unwrap();
    let body = json!({"amount_cents": 100, "blanks": blanks.iter().map(|b| b.to_wire()).collect::<Vec<_>>()});
    let post = |token: String, body: Value| {
        let url = format!("{}/u/withdraw", stack.server);
        async move { reqwest::Client::new().post(url).bearer_auth(token).json(&body).send().await.unwrap() }
    };
    let signed = || stack.backend.signatures();
    let before = signed();
    assert_eq!(post("sk-nobody".into(), body.clone()).await.status(), 401);
    assert_eq!(signed(), before, "an unknown key");
    // A session secret or voucher sent as the account key never gets as far as storage (P5).
    for not_a_key in [format!("{}abc", unlinkable_inference::SESSION_SECRET_PREFIX), "obv1.100.k.AAAA.BBBB".to_string()] {
        assert_eq!(post(not_a_key, body.clone()).await.status(), 401);
    }
    assert_eq!(signed(), before, "a secret as the account key");
    let first: Value = post(key.clone(), body.clone()).await.json().await.unwrap();
    assert_eq!(signed(), before + 2);
    let again: Value = post(key.clone(), body.clone()).await.json().await.unwrap();
    assert_eq!((again, signed()), (first, before + 2), "a repeat");
    let more = Blank::many(&client.keyset, Family::Paid, &[100]).unwrap();
    let broke = json!({"amount_cents": 100, "blanks": [more[0].to_wire()]});
    assert_eq!(post(key, broke).await.status(), 402);
    assert_eq!(signed(), before + 2, "an empty account");
}

/// Topping a session up with vouchers another device spent already: the server refuses (409,
/// naming them) and nothing is spent, so the rest go back into the wallet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_top_up_keeps_the_vouchers_that_were_not_spent() {
    use unlinkable_inference::net::{Client, Transport};
    let stack = start_stack().await;
    let key = new_account(&stack.server, 500).await;
    let keys = unlinkable_inference::seed::account_keys("9012 4471 3368 5520").unwrap();
    let keyset = Transport::new(&stack.server).fetch_keyset().await.unwrap();
    let client = Client::new(Transport::new(&stack.server), keyset).with_seed(keys.seed);
    let mut wallet = Wallet::in_memory();
    client.withdraw(&mut wallet, &key, 500).await.unwrap();
    let session = client.open(&mut wallet, Family::Paid, 50).await.unwrap();
    // Another device spends one of this wallet's vouchers.
    let mut copy = Wallet::from_json(&wallet.to_json()).unwrap();
    let elsewhere = client.open(&mut copy, Family::Paid, 10).await.unwrap();
    assert_ne!(elsewhere.secret, session.secret);
    let before = wallet.balance_millicents(Family::Paid);
    assert!(client.topup(&mut wallet, &session, 30).await.is_err(), "refused: some were spent");
    let after = wallet.balance_millicents(Family::Paid);
    assert!(after > 0 && after >= before - 50_000, "only the spent ones went: {before} -> {after}");
    // And the rest still top the session up.
    client.topup(&mut wallet, &session, 50).await.unwrap();
}


/// A dollar is many conversations: sessions start at 10¢ and grow as they are used, so two
/// devices with four conversations open between them all chat on a $1 account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dollar_spreads_over_many_open_conversations_on_two_devices() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 100).await;
    let seed = unlinkable_inference::seed::account_keys("5012 7743 1186 2209").unwrap().seed;
    let mut phone = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    let mut browser = Manager::connect(&stack.server, seed, None).await.unwrap();
    for m in [&mut phone, &mut browser] {
        m.api_key = Some(key.clone());
        m.start().await.unwrap();
    }
    for i in 0..4 {
        let m = if i % 2 == 0 { &mut phone } else { &mut browser };
        let s = m.session(&format!("chat-{i}")).await.expect("every conversation gets a session");
        assert_eq!(echo(&stack.server, &s).await, 200, "chat {i}");
    }
}

/// Money from before the account's code changed stays the account's: a device that knew the old
/// number keeps its seed after entering the new code and still finds what was withdrawn under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn money_from_before_a_new_account_code_is_still_found() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 100).await;
    let number = unlinkable_inference::seed::account_keys("7120 4433 0918 6652").unwrap().seed;
    let code = unlinkable_inference::seed::account_keys("Q3RTN-8XW1K-ZD4PM-07HJ2").map(|k| k.seed).unwrap_or_else(|_| {
        unlinkable_inference::seed::account_keys(&unlinkable_inference::seed::new_account_code()).unwrap().seed
    });
    // The phone, on the number, takes the dollar and spends 10¢ of it.
    let mut phone = Manager::connect(&stack.server, number.clone(), None).await.unwrap();
    phone.api_key = Some(key.clone());
    phone.start().await.unwrap();
    let s = phone.session("chat").await.unwrap();
    assert_eq!(echo(&stack.server, &s).await, 200);
    assert_eq!(balance_cents(&stack.server, &key).await, 0);
    // The browser was signed in with the number too, then enters the new code.
    let browser = Manager::connect(&stack.server, number, None).await.unwrap();
    let saved = browser.state();
    drop(browser);
    let mut browser = Manager::connect(&stack.server, code, Some(&saved)).await.unwrap();
    browser.api_key = Some(key.clone());
    browser.policy.keep_cents = 100;
    browser.start().await.unwrap();
    assert!(browser.wallet().balance_cents(Family::Paid) >= 80, "the old number's withdrawal is found: {}", browser.wallet().balance_cents(Family::Paid));
    let s = browser.session("chat").await.unwrap();
    assert_eq!(echo(&stack.server, &s).await, 200);
    assert!(browser.state().contains("previous_seeds"), "the old seed is kept");
}

/// When the wallet and the account are both empty, the money sitting in this device's quiet
/// conversations comes back to fund the one in use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quiet_conversations_give_their_money_to_the_one_in_use() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 20).await;
    let seed = unlinkable_inference::seed::account_keys("8834 2290 5571 0016").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    assert_eq!(m.wallet().balance_cents(Family::Paid), 20);
    let short = |secret: String| {
        let server = stack.server.clone();
        async move {
            reqwest::Client::new()
                .post(format!("{server}/v1/chat/completions"))
                .bearer_auth(secret)
                .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "hi"}]}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    for chat in ["a", "b"] {
        let s = m.session(chat).await.unwrap();
        assert_eq!(short(s).await, 200);
    }
    assert_eq!(balance_cents(&stack.server, &key).await, 0);
    m.policy.quiet_secs = 0;
    let s = m.session("c").await.expect("the quiet conversations' change funds it");
    assert_eq!(short(s).await, 200);
}

/// What web and Android do (the Manager): a conversation that finds the wallet empty is told to
/// wait (`Refilling`), and the account is asked only at the contact a random moment later; the
/// conversation goes on a random while after that, never right after the account's withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_never_asks_the_account_because_a_conversation_needs_money() {
    use unlinkable_inference::manager::{Manager, Refilling};
    let stack = start_stack().await;
    let key = new_account(&stack.server, 1_000).await;
    let seed = unlinkable_inference::seed::account_keys("4410 2876 3391 0057").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    m.api_key = Some(key.clone());
    m.policy.keep_cents = 50;
    m.policy.refill_cents = 100;
    m.policy.funding_cents = 100;
    m.policy.contact_min_secs = 3600;
    m.policy.contact_max_secs = 3600;
    m.policy.wait_min_secs = 2;
    m.policy.wait_max_secs = 3;
    m.policy.fund_now = false;
    let policy = m.policy.clone();
    m.start().await.unwrap();
    assert_eq!(balance_cents(&stack.server, &key).await, 900, "$1 when the app started");
    let first = m.session("one").await.unwrap();
    assert_eq!(echo(&stack.server, &first).await, 200);
    // The dollar is in that session: another conversation finds the wallet empty.
    let err = m.session("two").await.unwrap_err();
    assert!(err.downcast_ref::<Refilling>().is_some(), "{err:#}");
    assert!(m.refilling().is_some());
    m.tick().await;
    assert_eq!(balance_cents(&stack.server, &key).await, 900, "not asked at once");
    // The app is reopened while the chat waits (people do, when told to wait): starting doesn't
    // ask the account either. The wait, and the hold-back after it, carry on.
    let saved = m.state();
    let mut m = Manager::connect(&stack.server, seed.clone(), Some(&saved)).await.unwrap();
    m.api_key = Some(key.clone());
    m.policy = policy.clone();
    m.start().await.unwrap();
    assert_eq!(balance_cents(&stack.server, &key).await, 900, "reopening doesn't ask the account");
    assert!(m.refilling().is_some(), "the wait goes on");
    // The app keeps ticking (every 30 s; faster here) and holds the request until refilling()
    // says it may go.
    for _ in 0..40 {
        if m.refilling().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        m.tick().await;
    }
    assert!(m.refilling().is_none(), "filled, and the hold-back over");
    assert_eq!(balance_cents(&stack.server, &key).await, 800, "$1 at the contact");
    let second = m.session("two").await.unwrap();
    assert_eq!(echo(&stack.server, &second).await, 200);
    assert_account_never_follows_a_chat(&stack.backend.dump(), 900);
}

/// A conversation waiting for the wallet makes no requests, longer than a session may sit idle:
/// its session is kept, and the conversation goes on with it once the wallet is filled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_that_waits_keeps_its_session() {
    use unlinkable_inference::manager::{Manager, Refilling};
    let stack = start_stack().await;
    let key = new_account(&stack.server, 250).await;
    let seed = unlinkable_inference::seed::account_keys("5521 0983 4417 6620").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(key.clone());
    m.policy.keep_cents = 50;
    m.policy.refill_cents = 100;
    m.policy.funding_cents = 100;
    m.policy.contact_min_secs = 3600;
    m.policy.contact_max_secs = 3600;
    m.policy.wait_min_secs = 2;
    m.policy.wait_max_secs = 3;
    m.policy.fund_now = false;
    m.policy.idle_secs = 1;
    m.start().await.unwrap();
    let s = m.session("one").await.unwrap();
    let long = |secret: &str| {
        let body = json!({"model": "echo", "messages": [{"role": "user", "content": "x".repeat(600_000)}]});
        reqwest::Client::new().post(format!("{}/v1/chat/completions", stack.server)).bearer_auth(secret.to_string()).json(&body).send()
    };
    // The first spends the session's $1 (and some); the next gets a 402.
    assert_eq!(long(&s).await.unwrap().status(), 200);
    assert_eq!(long(&s).await.unwrap().status(), 402);
    let err = m.ran_out(&s, 0).await.unwrap_err();
    assert!(err.downcast_ref::<Refilling>().is_some(), "{err:#}");
    for _ in 0..40 {
        if m.refilling().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        m.tick().await;
    }
    assert!(m.refilling().is_none());
    m.ran_out(&s, 0).await.unwrap();
    assert_eq!(m.session("one").await.unwrap(), s, "the same session");
    let hash = unlinkable_inference::sha256_hex(&s);
    let row = stack.backend.dump()["sessions"].as_array().unwrap().iter().find(|r| r["secret_hash"] == hash.as_str()).cloned().unwrap();
    assert!(row["closed_at"].is_null(), "still open on the server, topped up: {row}");
}

/// Many conversations open at once and then close together, leaving over 64 dust and change
/// vouchers in the wallet. Opening the next session, topping up across >64 small vouchers, and
/// `exchange` all stay within the server's 64-voucher limit without losing a millicent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_closed_sessions_leaving_over_sixty_four_vouchers_still_open_topup_and_exchange() {
    let stack = start_stack().await;
    let api_key = new_account(&stack.server, 2_000).await;
    let opts = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };
    {
        let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
        let client = connect(&opts, &mut wallet).await.unwrap();
        client.withdraw(&mut wallet, &api_key, 500).await.unwrap();
    }

    let (proxy, url) = start_proxy(
        &opts,
        Settings {
            funding_cents: 10,
            ..Settings::default()
        },
    )
    .await;

    let http = reqwest::Client::new();
    // 12 parallel conversations each spend <1 millicent (~8 dust vouchers returned on close > 64 dust).
    for i in 0..12 {
        let resp = http
            .post(format!("{url}/v1/chat/completions"))
            .bearer_auth("local")
            .json(&json!({"model": "echo", "messages": [{"role": "user", "content": format!("chat {i}")}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    proxy.close_all().await;

    {
        let wallet = Wallet::open(opts.wallet_path()).unwrap();
        let dust = wallet.vouchers().iter().filter(|h| h.voucher.dust).count();
        assert!(dust > 64, "expected >64 dust vouchers in wallet, got {dust}");
    }

    // Opening a new conversation through the proxy succeeds and sweeps up to 64 vouchers.
    let resp = http
        .post(format!("{url}/v1/chat/completions"))
        .bearer_auth("local")
        .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "after mass close"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap_or_default());
    proxy.close_all().await;

    // Now test >64 whole-cent 1¢ vouchers: withdraw 80 × 1¢ into a fresh proxy's wallet.
    let opts2 = Options {
        server: stack.server.clone(),
        wallet: Some(temp_wallet()),
        pins: Vec::new(),
    };
    {
        let mut wallet = Wallet::open(opts2.wallet_path()).unwrap();
        let client = connect(&opts2, &mut wallet).await.unwrap();
        for _ in 0..80 {
            client.withdraw(&mut wallet, &api_key, 1).await.unwrap();
        }
        // Plus one $5 voucher: asking for $1.50 skips $5 in the first pass, hits 64 × 1¢, and
        // swaps the 64th 1¢ for $5 so the session opens with >= $1.50 in 64 vouchers.
        client.withdraw(&mut wallet, &api_key, 500).await.unwrap();
    }
    let (proxy2, url2) = start_proxy(
        &opts2,
        Settings {
            funding_cents: 150,
            ..Settings::default()
        },
    )
    .await;
    let resp = http
        .post(format!("{url2}/v1/chat/completions"))
        .bearer_auth("local")
        .json(&json!({"model": "echo", "messages": [{"role": "user", "content": "y".repeat(500_000)}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap_or_default());
    proxy2.close_all().await;

    // `exchange` consolidates >64 vouchers across batches while keeping exact millicents.
    let mut wallet = Wallet::open(opts.wallet_path()).unwrap();
    {
        let client = connect(&opts, &mut wallet).await.unwrap();
        for _ in 0..70 {
            client.withdraw(&mut wallet, &api_key, 1).await.unwrap();
        }
    }
    assert!(wallet.vouchers().len() > 64, "expected >64 vouchers before exchange: {}", wallet.vouchers().len());
    let before = wallet.balance_millicents(Family::Paid);
    let client = connect(&opts, &mut wallet).await.unwrap();
    client.exchange(&mut wallet, Family::Paid).await.unwrap();
    assert_eq!(wallet.balance_millicents(Family::Paid), before);
    assert!(wallet.vouchers().len() < 25, "consolidated into standard split: {}", wallet.vouchers().len());
}

/// The wallet takes $1 from the account at a time, not $5: a small account's own API key keeps
/// most of its balance while the wallet holds enough for a reply (Obscurify contact 1284).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wallet_tops_up_a_dollar_at_a_time() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 500).await;
    let seed = unlinkable_inference::seed::account_keys("3141 5926 5358 9793").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(key.clone());
    m.start().await.unwrap();
    // $1 at a time, until the wallet holds what it keeps ($2): as full as one $5 move made it,
    // so conversations don't run short and ask the account any more often.
    assert_eq!(m.wallet().balance_cents(Family::Paid), 200, "two $1 moves");
    assert_eq!(stack.backend.account_balance(&key), Some(300), "the rest stays on the account");
    let withdrawals = stack.backend.dump()["requests"].as_array().unwrap().iter().filter(|r| r["path"] == "/u/withdraw").count();
    assert_eq!(withdrawals, 2, "two withdrawals of $1, not one of $2");
}

/// An app can give the wallet's money back to the account: the wallet lists it as voucher codes
/// and drops only those the app says the server took; the list survives a restart until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wallet_hands_its_money_back_as_vouchers() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 500).await;
    let seed = unlinkable_inference::seed::account_keys("2718 2818 2845 9045").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed.clone(), None).await.unwrap();
    m.api_key = Some(key);
    m.start().await.unwrap();
    let codes = m.redeemable();
    let cents: i64 = codes.iter().map(|c| unlinkable_inference::voucher::Voucher::parse(c).unwrap().denomination_cents).sum();
    assert_eq!(cents, m.wallet().balance_cents(Family::Paid), "every cent of the wallet is listed");

    // The server took all but one: that one stays.
    let (kept, taken) = codes.split_last().unwrap();
    m.forget_vouchers(taken);
    assert_eq!(m.redeemable(), vec![kept.clone()]);
    let again = Manager::connect(&stack.server, seed, Some(&m.state())).await.unwrap();
    assert_eq!(again.redeemable(), vec![kept.clone()], "and after a restart");
}

/// A wallet that keeps nothing ahead (`keep_cents` 0, for an account whose own API key spends the
/// balance): opening takes nothing; a conversation that needs money takes $1 then, and goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_keeps_nothing_ahead_takes_a_dollar_when_a_chat_needs_it() {
    use unlinkable_inference::manager::Manager;
    let stack = start_stack().await;
    let key = new_account(&stack.server, 500).await;
    let seed = unlinkable_inference::seed::account_keys("1414 2135 6237 3095").unwrap().seed;
    let mut m = Manager::connect(&stack.server, seed, None).await.unwrap();
    m.api_key = Some(key.clone());
    m.policy.keep_cents = 0;
    m.start().await.unwrap();
    assert_eq!(m.wallet().balance_cents(Family::Paid), 0, "nothing taken ahead");
    assert_eq!(stack.backend.account_balance(&key), Some(500));
    let s = m.session("chat").await.unwrap();
    assert_eq!(echo(&stack.server, &s).await, 200, "the conversation went on");
    assert_eq!(stack.backend.account_balance(&key), Some(400), "one $1 move, when it was needed");
    m.tick().await;
    assert_eq!(stack.backend.account_balance(&key), Some(400), "and nothing more ahead of time");
}
