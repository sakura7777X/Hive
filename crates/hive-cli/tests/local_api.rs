use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;

const HIVE: &str = env!("CARGO_BIN_EXE_hive");

/// A whole, well-formed invite code as far as the command can tell.
fn invite(name: &str) -> String {
    hive_proto::signed::encode_code("HIVE1", &json!({ "name": name }))
}

struct Recorded {
    method: Method,
    uri: Uri,
    body: Bytes,
}

impl Recorded {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

struct Fake {
    dir: tempfile::TempDir,
    base: String,
    calls: mpsc::UnboundedReceiver<Recorded>,
}

impl Fake {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let dummy = hive_crypto::new_nonce().to_string();
        std::fs::write(dir.path().join("local-api.token"), format!("{dummy}\r\n")).unwrap();
        let expected = format!("Bearer {dummy}");
        let (tx, calls) = mpsc::unbounded_channel();
        // This fake agent's saved enrollment outcome (unix time of a refusal, 0 = none).
        let refused = Arc::new(AtomicI64::new(0));
        let app = Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let (tx, refused) = (tx.clone(), refused.clone());
                let authorized = headers.get("authorization").is_some_and(|v| v == &expected);
                async move {
                    if !authorized {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let rec = Recorded { method, uri, body };
                    let response = canned(&rec, &refused);
                    tx.send(rec).unwrap();
                    response
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { dir, base, calls }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(HIVE);
        cmd.env("HIVE_STATE_DIR", self.dir.path())
            .env("HIVE_API", &self.base)
            .current_dir(self.dir.path())
            .kill_on_drop(true);
        cmd
    }

    async fn run(&self, args: &[&str], exit: i32) -> Output {
        let out = self.command().args(args).output().await.unwrap();
        assert_eq!(
            out.status.code(),
            Some(exit),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn take(&mut self, method: Method, path: &str) -> Recorded {
        let rec = self.calls.try_recv().unwrap();
        assert_eq!(rec.method, method);
        assert_eq!(rec.uri.path(), path);
        rec
    }
}

fn canned(r: &Recorded, refused: &AtomicI64) -> Response {
    let path = r.uri.path();
    let value = match path {
        "/ui/v1/local" => match refused.load(Ordering::SeqCst) {
            0 => json!({"device_id":"x01","enrolled":true}),
            at => json!({"device_id":"x01","enrolled":false,
                "enroll_failed":{"reason":"rejected","at":at}}),
        },
        "/ui/v1/inbox" => json!([
            {"id":"abc1full","state":"pending","cc_owner":true,"request":{"to":"b02","from":"b03",
                "kind":{"kind":"access","scopes":["exec","files.read"],"ttl_secs":7200}}},
            {"id":"abc2","state":"pending","request":{"kind":{"kind":"application","text":"test"}}}
        ]),
        "/ui/v1/holds" => json!([
            {"id":1,"kind":"revocation","requested_by":"a01","target":"c07","reason":"项目结束","admission":null,"held_at":1700000000},
            {"id":2,"kind":"rekey","requested_by":"a01","target":null,"reason":null,"admission":"shared","held_at":null}
        ]),
        "/ui/v1/holds/9" => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"code":"conflict","message":"Upgrade these devices before switching: b02"})),
            )
                .into_response();
        }
        _ if path.starts_with("/ui/v1/holds/") && r.method == Method::POST => Value::Null,
        "/ui/v1/local/settings" if r.method == Method::GET => json!({
            "public_shelf_open":true, "notify_file_arrived":true, "update_window":[1,2],
            "road_open":{"tcp":[8080],"udp":[5353]}
        }),
        "/ui/v1/local/settings" => r.json(),
        "/ui/v1/local/enroll" => {
            // The desk refused this attempt (or, for "stale-code", an earlier one).
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let code = r.json()["code"].as_str().unwrap_or_default().to_owned();
            if code == invite("refused") {
                refused.store(now, Ordering::SeqCst);
            } else if code == invite("stale") {
                refused.store(now - 3600, Ordering::SeqCst);
            }
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "message":r.json()["code"]
                })),
            )
                .into_response();
        }
        "/cli/v1/exec" => return exec_stream(&r.json()),
        "/cli/v1/rollout" => {
            let req = r.json();
            let manifest: hive_proto::signed::Signed<hive_proto::release::ReleaseManifest> =
                serde_json::from_value(req["manifest"].clone()).unwrap();
            let version = manifest.decode_unverified().unwrap().version;
            let canary = |name: &str| {
                req["canary"]
                    .as_array()
                    .is_some_and(|list| list.iter().any(|d| d == name))
            };
            if canary("busy") && req["replace"] != true {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({"code":"conflict",
                        "message":"Rollout of 0.1.0 (order ord-0) is still in progress; replace it explicitly to start a new one"})),
                )
                    .into_response();
            }
            let (lines, left_out, warnings) = if canary("nopkg") {
                (
                    json!([]),
                    json!(["c02"]),
                    json!(["金丝雀 nopkg 的平台未知，请确认清单里有它能用的包"]),
                )
            } else {
                (json!(["c01", "c02"]), json!([]), json!([]))
            };
            json!({"order_id": "ord-1", "version": version, "lines": lines,
                "lines_without_package": left_out, "warnings": warnings, "result": null})
        }
        "/cli/v1/desk" if r.json()["action"] == "road.rekey" => {
            match r.json()["params"]["admission"].as_str() {
                Some("shared") => json!({"ok":false,"error":{"code":"conflict",
                    "message":"Upgrade these devices before switching: b02"}}),
                Some(_) => json!({"ok":true,"result":{"held_id":7}}),
                None => json!({"ok":true,"result":null}),
            }
        }
        _ if path.ends_with("/content") && r.method == Method::GET => {
            return b"abc\0".into_response();
        }
        _ if r.method == Method::DELETE => return StatusCode::NO_CONTENT.into_response(),
        _ => json!({"ok":true}),
    };
    Json(value).into_response()
}

fn exec_stream(request: &Value) -> Response {
    let result = json!({
        "exit_code":7, "stdout":"hello\n","stderr":"warning","duration_ms":5,"timed_out":false,
        "cancelled":false,"truncated":false,"stdout_bytes":6,"stderr_bytes":7,"output_sha256":"hash"
    });
    let exit = json!({"t":"exit","result":result});
    match request["target"].as_str().unwrap() {
        "error" => return "{\"t\":\"error\",\"message\":\"failed\"}\n".into_response(),
        "denied" => {
            return "{\"t\":\"error\",\"code\":\"needs_grant\",\"message\":\"secret-ish\"}\n"
                .into_response();
        }
        "forbidden" => {
            return "{\"t\":\"error\",\"code\":\"forbidden\",\"message\":\"secret-ish\"}\n"
                .into_response();
        }
        "short" => return "{\"t\":\"started\",\"pid\":12}\n".into_response(),
        "relay" => return exit.to_string().into_response(),
        _ => (),
    }
    let parts = vec![
        "{\"t\":\"stdout\",\"data\":\"hel".to_owned(),
        "lo\\n\"}\n{\"t\":\"stderr\",\"data\":\"warning\"}\n".to_owned(),
        format!("{exit}\n"),
    ];
    Body::from_stream(futures::stream::iter(
        parts.into_iter().map(Ok::<_, std::io::Error>),
    ))
    .into_response()
}

#[tokio::test]
async fn token_overrides_and_json() {
    let mut api = Fake::start().await;
    let out = api
        .command()
        .env("HIVE_API", "http://outside.test")
        .env_remove("HIVE_STATE_DIR")
        .args([
            "status",
            "--json",
            "--api",
            &api.base,
            "--token-file",
            "local-api.token",
        ])
        .output()
        .await
        .unwrap();
    assert!(out.status.success() && out.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"device_id":"x01","enrolled":true})
    );
    api.take(Method::GET, "/ui/v1/local");
    let code = invite("example-only");
    let out = api.run(&["enroll", &code, "--json"], 1).await;
    assert!(out.stdout.is_empty());
    let message = String::from_utf8(out.stderr).unwrap();
    assert!(message.contains("502") && !message.contains(&code));
}

#[tokio::test]
async fn enroll_says_why_the_desk_refused_this_attempt() {
    let api = Fake::start().await;
    // A refusal saved before this attempt is not its reason.
    let out = api.run(&["enroll", &invite("stale")], 1).await;
    let message = String::from_utf8(out.stderr).unwrap();
    assert!(
        message.contains("502") && !message.contains("拒绝"),
        "{message}"
    );
    let out = api.run(&["enroll", &invite("refused")], 1).await;
    let message = String::from_utf8(out.stderr).unwrap();
    assert!(message.contains("这次的入网申请被拒绝了"), "{message}");
    assert!(!message.contains(&invite("refused")));
}

#[tokio::test]
async fn a_code_cut_short_while_copying_is_caught_before_it_is_sent() {
    let mut api = Fake::start().await;
    let code = invite("a device with a long enough name");
    let cut = &code[..code.len() - 9];
    let out = api.run(&["enroll", cut], 1).await;
    let message = String::from_utf8(out.stderr).unwrap();
    let length = format!("收到 {} 个字符", cut.len());
    assert!(
        message.contains("不完整") && message.contains(&length),
        "{message}"
    );
    assert!(!message.contains(cut));
    // The front end missing.
    let out = api.run(&["enroll", &code[8..]], 1).await;
    let message = String::from_utf8(out.stderr).unwrap();
    assert!(message.contains("HIVE1-"), "{message}");
    assert!(api.calls.try_recv().is_err(), "nothing was sent");
}

#[tokio::test]
async fn both_exec_paths_and_stream_failures() {
    let mut api = Fake::start().await;
    let live = api
        .run(&["exec", "b02", "--timeout", "12", "--", "df", "-h"], 7)
        .await;
    assert_eq!(live.stdout, b"hello\n");
    assert_eq!(live.stderr, b"warning");
    let request = api.take(Method::POST, "/cli/v1/exec").json();
    assert_eq!(
        request,
        json!({"target":"b02","params":{"argv":["df","-h"],"timeout_secs":12}})
    );
    let out = api
        .run(&["--json", "exec", "b02", "--script", "echo ok"], 7)
        .await;
    assert!(out.stderr.is_empty());
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["exit_code"], 7);
    assert_eq!(result["stdout"], "hello\n");
    assert_eq!(
        api.take(Method::POST, "/cli/v1/exec").json()["params"],
        json!({"script":"echo ok"})
    );
    let relay = api.run(&["exec", "relay", "--", "df"], 7).await;
    assert_eq!((relay.stdout, relay.stderr), (live.stdout, live.stderr));
    for dev in ["error", "short"] {
        let out = api.run(&["exec", dev, "--", "df"], 1).await;
        assert!(out.stdout.is_empty() && !out.stderr.is_empty());
    }
    // A refusal says what to do next and never echoes the agent's message.
    let out = api.run(&["exec", "denied", "--", "df"], 1).await;
    let err = String::from_utf8(out.stderr).unwrap();
    let expected_hint = "hive request denied --exec --ttl 1h --reason \"<原因>\"";
    assert!(err.contains("没有在 denied 上执行命令的权限"), "{err}");
    assert!(err.contains(expected_hint), "{err}");
    assert!(!err.contains("secret-ish"), "{err}");

    // A policy prohibition does not suggest requesting a grant.
    let out = api.run(&["exec", "forbidden", "--", "df"], 1).await;
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("没有在 forbidden 上执行命令的权限"), "{err}");
    assert!(!err.contains("hive request"), "{err}");
    assert!(!err.contains("secret-ish"), "{err}");
}

#[tokio::test]
async fn exec_needs_grant_hint_is_accepted_by_request_validation() {
    let mut api = Fake::start().await;
    let out = api.run(&["exec", "denied", "--", "df"], 1).await;
    api.take(Method::POST, "/cli/v1/exec");
    let err = String::from_utf8(out.stderr).unwrap();
    let start = err
        .find("hive request ")
        .expect("needs_grant error must include a request example");
    let after = &err[start + "hive ".len()..];
    let end = after
        .find(" 申请")
        .expect("needs_grant example should end before ' 申请'");
    let args: Vec<String> = after[..end]
        .split_whitespace()
        .map(|s| s.trim_matches('"').to_owned())
        .collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    api.run(&arg_refs, 0).await;
    assert_eq!(
        api.take(Method::POST, "/ui/v1/requests").json(),
        json!({
            "to": "denied",
            "kind": { "kind": "access", "scopes": ["exec"], "ttl_secs": 3600 },
            "reason": "<原因>"
        })
    );
}

#[tokio::test]
async fn file_bytes_queries_and_no_overwrite() {
    let mut api = Fake::start().await;
    std::fs::write(api.dir.path().join("a & b.txt"), b"\0abc").unwrap();
    api.run(&["--json", "put", "a & b.txt", "b02:/clients/c07/"], 0)
        .await;
    let put = api.take(Method::PUT, "/ui/v1/devices/b02/files/content");
    assert_eq!(
        put.uri.query(),
        Some("folder=client&c=c07&path=a+%26+b.txt")
    );
    assert_eq!(put.body.as_ref(), b"\0abc");
    api.run(&["get", "b02:/fs//etc/hosts", "."], 0).await;
    let get = api.take(Method::GET, "/ui/v1/devices/b02/files/content");
    assert_eq!(get.uri.query(), Some("folder=path&c=&path=%2Fetc%2Fhosts"));
    api.run(&["get", "b02:/public/hosts", "."], 1).await;
    assert_eq!(
        std::fs::read(api.dir.path().join("hosts")).unwrap(),
        b"abc\0"
    );
    api.run(&["rm", "me:/public/a.txt"], 0).await;
    api.take(Method::DELETE, "/ui/v1/devices/me/files/content");
}

#[tokio::test]
async fn approval_checks_prefix_and_scope_before_posting() {
    let mut api = Fake::start().await;
    api.run(
        &[
            "request", "b02", "--exec", "--read", "--ttl", "2h", "--reason", "test",
        ],
        0,
    )
    .await;
    assert_eq!(
        api.take(Method::POST, "/ui/v1/requests").json(),
        json!({
            "to":"b02","kind":{"kind":"access","scopes":["exec","files.read"],"ttl_secs":7200},"reason":"test"
        })
    );
    // Tables say the state in Chinese; --json keeps the wire words.
    let table = String::from_utf8(api.run(&["inbox"], 0).await.stdout).unwrap();
    assert!(table.contains("abc1full  待处理  b03  b02"), "{table}");
    let raw = api.run(&["--json", "inbox"], 0).await.stdout;
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()[0]["state"],
        "pending"
    );
    api.take(Method::GET, "/ui/v1/inbox");
    api.take(Method::GET, "/ui/v1/inbox");
    for args in [
        &["approve", "abc"][..],
        &["approve", "abc1", "--scopes", "shell"],
        &["deny", "absent"],
    ] {
        api.run(args, 1).await;
        api.take(Method::GET, "/ui/v1/inbox");
        assert!(api.calls.is_empty());
    }
    api.run(&["approve", "abc1", "--ttl", "1h"], 0).await;
    api.take(Method::GET, "/ui/v1/inbox");
    assert_eq!(
        api.take(Method::POST, "/ui/v1/inbox/abc1full/decide")
            .json(),
        json!({
            "approve":true,"ttl_secs":3600,"scopes":["exec","files.read"],"target":"b02","requester":"b03"
        })
    );
    api.run(&["deny", "abc2", "--note", "later"], 0).await;
    api.take(Method::GET, "/ui/v1/inbox");
    assert_eq!(
        api.take(Method::POST, "/ui/v1/inbox/abc2/decide").json(),
        json!({"approve":false,"note":"later"})
    );
}

#[tokio::test]
async fn metadata_resolves_me_and_limits_the_encoded_avatar() {
    let mut api = Fake::start().await;
    let file = api.dir.path().join("avatar.png");
    let mut image = b"\x89PNG\r\n\x1a\n".to_vec();
    std::fs::write(&file, &image).unwrap();
    let args = ["meta", "me", "--name", "office", "--avatar", "avatar.png"];
    api.run(&args, 0).await;
    api.take(Method::GET, "/ui/v1/local");
    let body = api.take(Method::POST, "/ui/v1/devices/me/meta").json();
    assert_eq!(body["device"], "x01");
    assert_eq!(body["avatar"], "data:image/png;base64,iVBORw0KGgo=");
    image.resize(74 * 1024, 0);
    std::fs::write(file, image).unwrap();
    api.run(&args, 1).await;
    assert!(api.calls.is_empty());
}

#[tokio::test]
async fn management_mapping_and_read_modify_write() {
    let mut api = Fake::start().await;
    api.run(&["settings", "--public-shelf", "off"], 0).await;
    api.take(Method::GET, "/ui/v1/local/settings");
    assert_eq!(
        api.take(Method::PUT, "/ui/v1/local/settings").json(),
        json!({
            "public_shelf_open":false, "notify_file_arrived":true, "update_window":[1,2],
            "road_open":{"tcp":[8080],"udp":[5353]}
        })
    );
    api.run(&["fallback", "on"], 0).await;
    assert_eq!(
        api.take(Method::POST, "/cli/v1/desk").json(),
        json!({"action":"relay.fallback","params":{"mode":"force_on"}})
    );
    api.run(
        &[
            "--json", "invite", "--name", "test", "--role", "B", "--ttl", "1d",
        ],
        0,
    )
    .await;
    assert_eq!(
        api.take(Method::POST, "/cli/v1/invite").json(),
        json!({"role":"B","name":"test","ttl_hours":24})
    );
}

#[tokio::test]
async fn road_settings_preserve_unspecified_protocol_and_clear_explicitly() {
    let mut api = Fake::start().await;
    let path = "/ui/v1/local/settings";
    let display = api.run(&["settings"], 0).await;
    api.take(Method::GET, path);
    let display = String::from_utf8(display.stdout).unwrap();
    assert!(display.contains("TCP [8080]") && display.contains("UDP [5353]"));
    for (args, expected) in [
        (
            vec!["settings", "--road-tcp", "8080,3389,8080"],
            json!({"tcp":[3389,8080],"udp":[5353]}),
        ),
        (
            vec!["settings", "--road-tcp", "3389,8080", "--road-udp", "3389"],
            json!({"tcp":[3389,8080],"udp":[3389]}),
        ),
        (vec!["settings", "--road-clear"], json!({"tcp":[],"udp":[]})),
    ] {
        api.run(&args, 0).await;
        api.take(Method::GET, path);
        let body = api.take(Method::PUT, path).json();
        assert_eq!(body["road_open"], expected);
        assert_eq!(body["update_window"], json!([1, 2]));
    }
    api.run(&["settings", "--road-clear", "--road-tcp", "80"], 2)
        .await;
    api.run(&["settings", "--road-udp", "0"], 2).await;
    assert!(api.calls.is_empty());
}

#[tokio::test]
async fn root_refuses_pipes_before_loading_a_token() {
    let out = Command::new(HIVE)
        .env("HIVE_API", "invalid")
        .args(["root", "init", "--json"])
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("终端"));
}

#[tokio::test]
async fn mcp_stdio_exposes_only_the_allowlist_and_never_streams_exec_text() {
    let mut api = Fake::start().await;
    let mut child = api
        .command()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let messages = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}
        }}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hive_exec","arguments":{"dev":"b02","argv":["df"]}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hive_request","arguments":{"dev":"b02","read":true,"ttl":"1h","reason":"test"}}}),
    ];
    for req in messages {
        input
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let Some(id) = req["id"].as_u64() else {
            continue;
        };
        let line = timeout(Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id);
        assert!(reply.get("error").is_none(), "{reply}");
        let result = &reply["result"];
        match id {
            2 => {
                let mut names = result["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| {
                        assert!(t["inputSchema"].is_object());
                        t["name"].as_str().unwrap()
                    })
                    .collect::<Vec<_>>();
                names.sort_unstable();
                assert_eq!(
                    names,
                    [
                        "hive_approve",
                        "hive_deny",
                        "hive_devices",
                        "hive_exec",
                        "hive_get",
                        "hive_inbox",
                        "hive_ls",
                        "hive_ps",
                        "hive_put",
                        "hive_request",
                        "hive_rm",
                        "hive_status"
                    ]
                );
            }
            3 | 4 => {
                assert_ne!(result["isError"], true, "{result}");
                let payload: Value =
                    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
                if id == 3 {
                    assert_eq!(payload["exit_code"], 7);
                    api.take(Method::POST, "/cli/v1/exec");
                } else {
                    assert_eq!(
                        api.take(Method::POST, "/ui/v1/requests").json()["kind"]["scopes"],
                        json!(["files.read"])
                    );
                }
            }
            _ => (),
        }
    }
    drop(input);
    assert!(
        timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn rekey_says_accepted_held_or_why_refused() {
    // Review G-08: a held or refused rekey is never reported as done.
    let mut api = Fake::start().await;
    let out = api.run(&["rekey"], 0).await;
    assert_eq!(
        api.take(Method::POST, "/cli/v1/desk").json(),
        json!({"action":"road.rekey","params":{}})
    );
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("已提交换锁")
    );
    let out = api.run(&["rekey", "--admission", "cards"], 0).await;
    assert_eq!(
        api.take(Method::POST, "/cli/v1/desk").json()["params"],
        json!({"admission":"credential"})
    );
    let held = String::from_utf8(out.stdout).unwrap();
    assert!(held.contains("拦下") && held.contains("#7"));
    let out = api.run(&["rekey", "--admission", "shared"], 1).await;
    assert!(String::from_utf8(out.stderr).unwrap().contains("b02"));
}

#[tokio::test]
async fn held_list_release_drop_and_refusal() {
    let mut api = Fake::start().await;
    let out = api.run(&["held"], 0).await;
    api.take(Method::GET, "/ui/v1/holds");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("#1")
            && text.contains("吊销设备")
            && text.contains("c07")
            && text.contains("项目结束")
    );
    assert!(text.contains("#2") && text.contains("换锁并切换为共享密码"));

    let out = api.run(&["--json", "held"], 0).await;
    api.take(Method::GET, "/ui/v1/holds");
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 2);

    let out = api.run(&["held", "release", "1"], 0).await;
    assert_eq!(
        api.take(Method::POST, "/ui/v1/holds/1").json(),
        json!({"release": true})
    );
    assert!(String::from_utf8(out.stdout).unwrap().contains("已放行 #1"));

    let out = api.run(&["held", "drop", "2"], 0).await;
    assert_eq!(
        api.take(Method::POST, "/ui/v1/holds/2").json(),
        json!({"release": false})
    );
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("已不放行 #2")
    );

    let out = api.run(&["held", "release", "9"], 1).await;
    api.take(Method::POST, "/ui/v1/holds/9");
    assert!(String::from_utf8(out.stderr).unwrap().contains("b02"));
}

#[tokio::test]
async fn update_push_handles_local_manifest_canary_wait_replace_json_and_non_https() {
    let mut api = Fake::start().await;
    let key = hive_crypto::DeviceKey::generate();
    let manifest = key.sign(&hive_proto::release::ReleaseManifest {
        v: 1,
        version: "0.1.1".into(),
        published_at: 1_700_000_000,
        easytier_version: "2.6.4".into(),
        notes: "bugfix".into(),
        artifacts: vec![],
        cli: vec![],
    });
    let manifest_json = serde_json::to_value(&manifest).unwrap();
    std::fs::write(
        api.dir.path().join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    // No canary, no rollout: clap refuses before the agent is asked.
    let out = api.run(&["update", "push", "manifest.json"], 2).await;
    assert!(String::from_utf8(out.stderr).unwrap().contains("--canary"));
    assert!(api.calls.is_empty());

    // Canaries (including `me`) and a custom `--wait`; the C devices ride in the last batch.
    let out = api
        .run(
            &[
                "update",
                "push",
                "manifest.json",
                "--canary",
                "b02",
                "--canary",
                "me",
                "--wait",
                "10m",
            ],
            0,
        )
        .await;
    api.take(Method::GET, "/ui/v1/local");
    assert_eq!(
        api.take(Method::POST, "/cli/v1/rollout").json(),
        json!({"manifest": manifest_json, "canary": ["b02", "x01"], "wait_secs": 600, "replace": false})
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "已开始推送 0.1.1：先给 2 台金丝雀；每批健康 10 分钟后，再推 25% 的主网设备，最后推全部（你自己的设备只在最后一批收到提示）\n\
         最后一批计划交给 2 台专线设备的上级转交（上级离线或还没报上这条专线时，等它报上来再转交）：c01、c02"
    );

    // Missing compact package and an unknown platform are said out loud.
    let out = api
        .run(&["update", "push", "manifest.json", "--canary", "nopkg"], 0)
        .await;
    api.take(Method::POST, "/cli/v1/rollout");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("清单里没有精简版，1 台专线设备这次不会更新"),
        "{text}"
    );
    assert!(text.contains("注意：金丝雀 nopkg 的平台未知"), "{text}");

    // A rollout in progress is kept unless `--replace` is given.
    let out = api
        .run(&["update", "push", "manifest.json", "--canary", "busy"], 1)
        .await;
    api.take(Method::POST, "/cli/v1/rollout");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("still in progress"), "{err}");
    api.run(
        &[
            "update",
            "push",
            "manifest.json",
            "--canary",
            "busy",
            "--replace",
        ],
        0,
    )
    .await;
    assert_eq!(
        api.take(Method::POST, "/cli/v1/rollout").json()["replace"],
        true
    );

    // `--json` outputs raw JSON on stdout without extra text.
    let out = api
        .run(
            &[
                "--json",
                "update",
                "push",
                "manifest.json",
                "--canary",
                "b02",
            ],
            0,
        )
        .await;
    assert!(out.stderr.is_empty());
    api.take(Method::POST, "/cli/v1/rollout");
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["lines"],
        json!(["c01", "c02"])
    );

    // Non-HTTPS URLs are refused locally before contacting the agent.
    for url in [
        "http://example.invalid/manifest.json",
        "ftp://example.invalid/manifest.json",
        "file:///tmp/manifest.json",
    ] {
        let out = api
            .run(&["update", "push", url, "--canary", "b02"], 1)
            .await;
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8(out.stderr).unwrap().contains("https://"),
            "{url}"
        );
        assert!(api.calls.is_empty());
    }
}
