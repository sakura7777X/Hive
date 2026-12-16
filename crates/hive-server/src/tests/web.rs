use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use hive_crypto::{
    proofs::{new_web_key64, web_login_hash, web_login_token, web_proof},
    sha256_hex,
};
use hive_proto::{
    Nonce, SignatureBytes, Signed, SignedType,
    envelope::{Envelope, Reply, WebInviteResult, WebUnbanParams},
    invite::WebInvite,
    signed::signing_input,
    ui::{
        BrowserInfo, Viewer, WebChallenge, WebEnrollBody, WebEntry, WebLoginBody, web_login_message,
    },
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use zeroize::Zeroizing;

#[tokio::test]
async fn owner_requires_matching_root_countersignature() {
    let l = Lab::new().await;
    let x = l.a.child("owner", Role::X);
    let mut ws = l.connect(&x).await;
    let p = json!({"ip":"127.0.0.1"});
    assert!(!desk(&mut ws, &x, Action::WebUnban, p.clone()).await);
    let mut outer = x.letter(Recipient::Server, Action::WebUnban, &p);
    let mut e = outer.envelope.decode_unverified().unwrap();
    e.params = json!(l.root.sign(&e));
    outer.envelope = x.key.sign(&e);
    send(
        &mut ws,
        D::Send {
            client_ref: 1,
            letter: outer,
            body_b64: None,
        },
    )
    .await;
    assert!(
        matches!(until(&mut ws,|f|matches!(f,S::DeskReply{..})).await,S::DeskReply{reply,..} if reply.ok)
    );
    e.id = new_nonce();
    let letter = Letter {
        chain: x.chain.clone(),
        envelope: x.key.sign(&e),
    };
    send(
        &mut ws,
        D::Send {
            client_ref: 2,
            letter,
            body_b64: None,
        },
    )
    .await;
    assert!(
        matches!(until(&mut ws,|f|matches!(f,S::DeskReply{..})).await,S::DeskReply{reply,..} if !reply.ok)
    );
}

async fn login(l: &Lab, sk: &SigningKey, key: &PublicKey, pin: &str) -> Response {
    let c: WebChallenge = body(
        l.request("@auth/challenge", Some(json!({"pubkey":key})), "")
            .await,
    )
    .await;
    let sig: Signature = sk.sign(&web_login_message(&c.nonce));
    let login = WebLoginBody {
        pubkey: key.clone(),
        nonce: c.nonce,
        sig: SignatureBytes(sig.to_bytes().to_vec()).to_canonical(),
        pin: pin.into(),
        browser: BrowserInfo::default(),
    };
    l.request("@auth/login", Some(json!(login)), "").await
}
#[tokio::test]
async fn hidden_entry_and_headers() {
    let l = Lab::new().await;
    let root = &l.app.config.web.web_root;
    std::fs::create_dir(root).unwrap();
    std::fs::write(root.join("index.html"), "test").unwrap();
    for path in [
        "/",
        "/ui/v1/me",
        "/ui/v1/auth/entry",
        "/_p/wrong/ui/v1/me",
        "/_p/wrong/ui/v1/auth/entry",
        "/index.html",
        "/api/v1/no",
    ] {
        let r = l.request(path, None, "").await;
        assert_eq!(r.status(), 404);
        for name in [
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "referrer-policy",
        ] {
            assert!(r.headers().contains_key(name));
        }
        assert_eq!(to_bytes(r.into_body(), 100).await.unwrap(), "Not Found\n");
    }
    assert_eq!(
        l.request(&format!("/_p/{}/", l.app.config.web.entry_token), None, "")
            .await
            .status(),
        200
    );
    assert_eq!(l.request("@me", None, "").await.status(), 401);
}
#[tokio::test]
async fn browser_approval_bans_and_unban() {
    let l = Lab::new().await;
    let a = &l.a;
    let mut ws = l.connect(a).await;
    let sk = SigningKey::from_slice(&hive_crypto::random_bytes::<32>()).unwrap();
    let key = PublicKey::P256(sk.verifying_key().to_sec1_point(false).as_bytes().to_vec());
    let secret = new_web_key64();
    let token = web_login_token(&secret);
    let id = new_nonce();
    let i = WebInvite {
        v: 1,
        id: id.clone(),
        device_id: "browser".parse().unwrap(),
        name: "browser".into(),
        login_hash: web_login_hash(&token),
        issuer: a.id().clone(),
        issued_at: now(),
        expires_at: now() + 600,
    };
    let r = desk_reply(
        &mut ws,
        a,
        Action::WebInvite,
        json!({"invite":a.key.sign(&i)}),
    )
    .await;
    assert!(r.ok);
    // A learns where the new browser signs in, so the owner never has to read the desk config.
    let w: WebInviteResult = serde_json::from_value(r.result).unwrap();
    let base = l.app.config.public_url.as_str().trim_end_matches('/');
    assert_eq!(
        w.entry_url,
        format!("{base}/_p/{}/", l.app.config.web.entry_token)
    );
    let mut req = WebEnrollBody {
        pubkey: key.clone(),
        proof: web_proof(&secret, &id, &key),
        login_token: token,
        pin: "1357".into(),
        fixed_pin: None,
        browser: BrowserInfo {
            fingerprint: "test".into(),
            ..Default::default()
        },
    };
    let r = l.request("@auth/enroll", Some(json!(req)), "").await;
    assert_eq!(r.status(), 200);
    let header = r.headers()["set-cookie"].to_str().unwrap();
    assert!(header.contains("HttpOnly; Secure; SameSite=Strict; Max-Age=43200"));
    let cookie = header.split(';').next().unwrap();
    let me: Viewer = body(l.request("@me", None, cookie).await).await;
    assert!(!me.can_sign);
    until(
        &mut ws,
        |f| matches!(f,S::EnrollPending{browsers,..} if browsers.len()==1),
    )
    .await;
    let mut b = badge(
        "browser",
        Role::X,
        key.clone(),
        Issuer::Device(a.id().clone()),
    );
    b.holder = HolderKind::Browser;
    b.enc_pubkey = None;
    send(
        &mut ws,
        D::IssueWebBadge {
            invite_id: id,
            chain: a.issue(b),
        },
    )
    .await;
    until(&mut ws, |f| matches!(f, S::Directory { .. })).await;
    let me: Viewer = body(l.request("@me", None, cookie).await).await;
    assert!(me.can_sign);
    relay_files(&l, &mut ws, &sk, &key, cookie).await;
    phone_from_the_browser(&l, &sk, &key, cookie).await;
    req.login_token = "wrong".into();
    for _ in 0..3 {
        assert_eq!(
            l.request("@auth/enroll", Some(json!(req)), "")
                .await
                .status(),
            401
        );
    }
    req.browser.fingerprint = "another".into();
    assert_eq!(
        l.request("@auth/enroll", Some(json!(req)), "")
            .await
            .status(),
        403
    );
    assert_eq!(login(&l, &sk, &key, "1357").await.status(), 200);
    for _ in 0..5 {
        assert_eq!(login(&l, &sk, &key, "0000").await.status(), 401);
    }
    assert_eq!(
        l.request("@auth/challenge", Some(json!({"pubkey":key})), "")
            .await
            .status(),
        403
    );
    assert_eq!(l.request("@auth/session", None, cookie).await.status(), 401);
    assert!(
        desk(
            &mut ws,
            a,
            Action::WebUnban,
            json!(WebUnbanParams {
                pubkey: Some(key.clone()),
                ip: Some("127.0.0.1".into()),
                fingerprint: Some("test".into()),
            })
        )
        .await
    );
    assert_eq!(login(&l, &sk, &key, "1357").await.status(), 200);
}

/// A letter signed by the browser `id`.
fn browser_letter(
    (sk, key): (&SigningKey, &PublicKey),
    chain: &BadgeChain,
    id: &DeviceId,
    to: Recipient,
    action: Action,
    params: Value,
    body_sha256: Option<String>,
) -> (Nonce, Letter) {
    let env = Envelope {
        v: 1,
        id: new_nonce(),
        from: id.clone(),
        to,
        action,
        params,
        issued_at: now(),
        expires_at: now() + 60,
        grant: None,
        body_sha256,
    };
    let raw = serde_json::to_vec(&env).unwrap();
    let sig: Signature = sk.sign(&signing_input(Envelope::DOMAIN, &raw));
    let letter = Letter {
        chain: chain.clone(),
        envelope: Signed::from_parts(&raw, key.clone(), SignatureBytes(sig.to_bytes().to_vec())),
    };
    (env.id, letter)
}

/// The owner's phone browser can fetch the phone's own config file.
async fn phone_from_the_browser(l: &Lab, sk: &SigningKey, key: &PublicKey, cookie: &str) {
    let id: DeviceId = "browser".parse().unwrap();
    let chain = l.device(&id).await.chain;
    let (env_id, letter) = browser_letter(
        (sk, key),
        &chain,
        &id,
        Recipient::Server,
        Action::PhoneAdd,
        json!({"name":"iPhone"}),
        None,
    );
    let submit = json!({"letter":letter,"wait_ms":3000});
    let response = l.request("@letters", Some(submit.clone()), cookie).await;
    assert_eq!(response.headers()["cache-control"], "no-store");
    let reply: DeskReply = body(response).await;
    assert!(reply.ok && reply.in_reply_to == env_id);
    let made: hive_proto::envelope::PhoneConfig = serde_json::from_value(reply.result).unwrap();
    assert!(made.config.contains("local_private_key"));
    // Not twice, and not without a session.
    assert_ne!(
        l.request("@letters", Some(submit.clone()), cookie)
            .await
            .status(),
        200
    );
    assert_eq!(l.request("@letters", Some(submit), "").await.status(), 401);
    let list: hive_proto::ui::PhoneList = body(l.request("@phones", None, cookie).await).await;
    assert_eq!(list.phones.len(), 1);
}

async fn relay_files(l: &Lab, ws: &mut Socket, sk: &SigningKey, key: &PublicKey, cookie: &str) {
    let id: DeviceId = "browser".parse().unwrap();
    let chain = l.device(&id).await.chain;
    let bytes = b"transfer-test";
    let hash = sha256_hex(bytes);
    for action in [Action::FilesPut, Action::FilesGet] {
        let put = action == Action::FilesPut;
        let (env_id, letter) = browser_letter(
            (sk, key),
            &chain,
            &id,
            Recipient::Device(l.a.id().clone()),
            action,
            json!({"folder":{"kind":"public"},"path":"test","size":bytes.len(),"sha256":hash}),
            put.then(|| hash.clone()),
        );
        let submit = json!({"letter":letter,"wait_ms":3000});
        let request = async {
            if put {
                let data = format!(
                    "--boundary\r\nContent-Disposition: form-data; name=\"letter\"\r\n\r\n{submit}\r\n--boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test\"\r\n\r\ntransfer-test\r\n--boundary--\r\n"
                );
                let req =
                    Request::post(format!("/_p/{}/ui/v1/upload", l.app.config.web.entry_token))
                        .header("cookie", cookie)
                        .header("content-type", "multipart/form-data; boundary=boundary")
                        .body(Body::from(data))
                        .unwrap();
                l.router.clone().oneshot(req).await.unwrap()
            } else {
                l.request("@download", Some(submit), cookie).await
            }
        };
        let peer = async {
            let S::Deliver {
                relay_id, body_b64, ..
            } = until(ws, |f| matches!(f, S::Deliver { .. })).await
            else {
                panic!()
            };
            assert_eq!(body_b64, put.then(|| STANDARD.encode(bytes)));
            let reply =
                l.a.writer()
                    .reply(&id, &env_id, Ok(json!({"size":bytes.len()})), now());
            send(
                ws,
                D::Reply {
                    relay_id,
                    reply,
                    body_b64: (!put).then(|| STANDARD.encode(bytes)),
                },
            )
            .await;
        };
        let (response, ()) = tokio::join!(request, peer);
        assert_eq!(response.status(), 200);
        if put {
            let reply: Signed<Reply> = body(response).await;
            assert!(
                hive_crypto::verify_reply(&reply, &l.a.key.public(), &env_id)
                    .unwrap()
                    .ok
            );
        } else {
            assert!(response.headers().contains_key("content-disposition"));
            assert_eq!(
                &to_bytes(response.into_body(), 100).await.unwrap()[..],
                bytes
            );
        }
    }
    assert!(l.app.waiting.lock().unwrap().is_empty());
}

async fn request_from(l: &Lab, path: &str, body: Option<Value>, forwarded_for: &str) -> Response {
    let path = if let Some(suffix) = path.strip_prefix('@') {
        format!("/_p/{}/ui/v1/{}", l.app.config.web.entry_token, suffix)
    } else {
        path.to_string()
    };
    let req = Request::builder()
        .uri(path)
        .method(if body.is_some() { "POST" } else { "GET" })
        .header("content-type", "application/json")
        .header("x-forwarded-for", forwarded_for)
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    l.router.clone().oneshot(req).await.unwrap()
}

async fn invite_browser(
    l: &Lab,
    ws: &mut Socket,
    name: &str,
) -> (SigningKey, PublicKey, WebEnrollBody) {
    let sk = SigningKey::from_slice(&hive_crypto::random_bytes::<32>()).unwrap();
    let key = PublicKey::P256(sk.verifying_key().to_sec1_point(false).as_bytes().to_vec());
    let secret = new_web_key64();
    let token = web_login_token(&secret);
    let id = new_nonce();
    let invite = WebInvite {
        v: 1,
        id: id.clone(),
        device_id: name.parse().unwrap(),
        name: name.into(),
        login_hash: web_login_hash(&token),
        issuer: l.a.id().clone(),
        issued_at: now(),
        expires_at: now() + 600,
    };
    let reply = desk_reply(
        ws,
        &l.a,
        Action::WebInvite,
        json!({"invite": l.a.key.sign(&invite)}),
    )
    .await;
    assert!(reply.ok);
    let req = WebEnrollBody {
        pubkey: key.clone(),
        proof: web_proof(&secret, &id, &key),
        login_token: token,
        pin: "1357".into(),
        fixed_pin: None,
        browser: BrowserInfo {
            fingerprint: format!("fp-{name}"),
            ..Default::default()
        },
    };
    (sk, key, req)
}

#[tokio::test]
async fn web_pin_storage_live_reload_and_entry_endpoint() {
    let l = Lab::new().await;
    let config_path = l.app.config.data_dir.join("hive-server.toml");

    // Initially not set; entry endpoint reports false without authentication.
    assert!(
        !crate::web_pin_status(Config::load(&config_path).unwrap())
            .await
            .unwrap()
    );
    let entry: WebEntry = body(l.request("@auth/entry", None, "").await).await;
    assert!(!entry.fixed_pin);

    // Invalid PIN formats are rejected.
    for bad in ["", "123", "1234567890123", "12ab", "12 34"] {
        assert!(
            crate::set_web_pin(
                Config::load(&config_path).unwrap(),
                Zeroizing::new(bad.into()),
            )
            .await
            .is_err()
        );
    }

    // Set fixed PIN via a separate DB handle while the server has hive.db open.
    crate::set_web_pin(
        Config::load(&config_path).unwrap(),
        Zeroizing::new("246810".into()),
    )
    .await
    .unwrap();
    assert!(
        crate::web_pin_status(Config::load(&config_path).unwrap())
            .await
            .unwrap()
    );

    // Live reload: running server sees it immediately without restart.
    let entry: WebEntry = body(l.request("@auth/entry", None, "").await).await;
    assert!(entry.fixed_pin);

    // Raw DB row stores only Argon2id hash + salt, never the plaintext PIN.
    let raw_doc: String = l
        .app
        .tx(|ctx| {
            Ok(ctx.db.query_row(
                "SELECT doc FROM records WHERE bucket='system' AND id='web_fixed_pin'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(!raw_doc.contains("246810"));

    // Clearing takes effect immediately as well.
    crate::clear_web_pin(Config::load(&config_path).unwrap())
        .await
        .unwrap();
    assert!(
        !crate::web_pin_status(Config::load(&config_path).unwrap())
            .await
            .unwrap()
    );
    let entry: WebEntry = body(l.request("@auth/entry", None, "").await).await;
    assert!(!entry.fixed_pin);

    // Entry route is rate-limited per IP.
    for _ in 0..60 {
        assert_eq!(
            request_from(&l, "@auth/entry", None, "198.51.100.77")
                .await
                .status(),
            200
        );
    }
    assert_eq!(
        request_from(&l, "@auth/entry", None, "198.51.100.77")
            .await
            .status(),
        429
    );
}

#[tokio::test]
async fn fixed_pin_enroll_cases_preserve_key_and_hide_reason() {
    let l = Lab::new().await;
    let config_path = l.app.config.data_dir.join("hive-server.toml");
    let mut ws = l.connect(&l.a).await;

    // When no fixed PIN is set, extra fixed_pin is ignored and enroll behaves as before.
    let (_sk0, _key0, mut req0) = invite_browser(&l, &mut ws, "browser-no-pin").await;
    req0.fixed_pin = Some("999999".into());
    assert_eq!(
        request_from(&l, "@auth/enroll", Some(json!(req0)), "198.51.100.1")
            .await
            .status(),
        200
    );

    // Enable fixed PIN on the running server.
    crate::set_web_pin(
        Config::load(&config_path).unwrap(),
        Zeroizing::new("654321".into()),
    )
    .await
    .unwrap();

    let (sk1, key1, mut req1) = invite_browser(&l, &mut ws, "browser-with-pin").await;

    // Capture exact response for a wrong login key (with right fixed PIN).
    let mut wrong_key = req1.clone();
    wrong_key.login_token = "wrong-token".into();
    wrong_key.fixed_pin = Some("654321".into());
    wrong_key.browser.fingerprint = "fp-wrong-key".into();
    let wrong_key_res =
        request_from(&l, "@auth/enroll", Some(json!(wrong_key)), "198.51.100.2").await;
    let wrong_key_status = wrong_key_res.status();
    let wrong_key_body = to_bytes(wrong_key_res.into_body(), 1024).await.unwrap();
    assert_eq!(wrong_key_status, 401);

    // Missing fixed_pin fails with the exact same status and body.
    req1.fixed_pin = None;
    let missing_res = request_from(&l, "@auth/enroll", Some(json!(req1)), "198.51.100.3").await;
    assert_eq!(missing_res.status(), wrong_key_status);
    assert_eq!(
        to_bytes(missing_res.into_body(), 1024).await.unwrap(),
        wrong_key_body
    );

    // Wrong fixed_pin fails with the exact same status and body.
    req1.fixed_pin = Some("739182".into());
    let wrong_pin_res = request_from(&l, "@auth/enroll", Some(json!(req1)), "198.51.100.3").await;
    assert_eq!(wrong_pin_res.status(), wrong_key_status);
    assert_eq!(
        to_bytes(wrong_pin_res.into_body(), 1024).await.unwrap(),
        wrong_key_body
    );

    // After missing/wrong fixed_pin, the 64-char key is still usable and succeeds with the right fixed_pin.
    req1.fixed_pin = Some("654321".into());
    assert_eq!(
        request_from(&l, "@auth/enroll", Some(json!(req1)), "198.51.100.3")
            .await
            .status(),
        200
    );

    // Enrolled browser later logs in with only its own browser PIN (unaffected by fixed PIN).
    assert_eq!(login(&l, &sk1, &key1, "1357").await.status(), 200);

    // Audit records never contain either the fixed PIN or wrong attempts.
    let audit_rows: Vec<String> = l
        .app
        .tx(|ctx| {
            let mut stmt = ctx.db.prepare("SELECT event FROM audit")?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await
        .unwrap();
    for row in &audit_rows {
        assert!(!row.contains("654321"));
        assert!(!row.contains("739182"));
    }
}

#[tokio::test]
async fn fixed_pin_three_wrong_attempts_trigger_ban() {
    let l = Lab::new().await;
    let config_path = l.app.config.data_dir.join("hive-server.toml");
    let mut ws = l.connect(&l.a).await;

    crate::set_web_pin(
        Config::load(&config_path).unwrap(),
        Zeroizing::new("2468".into()),
    )
    .await
    .unwrap();

    let (_sk, _key, mut req) = invite_browser(&l, &mut ws, "browser-ban").await;
    req.fixed_pin = Some("1111".into());
    for _ in 0..3 {
        assert_eq!(
            request_from(&l, "@auth/enroll", Some(json!(req)), "198.51.100.50")
                .await
                .status(),
            401
        );
    }

    // 4th attempt from the banned IP is rejected with 403 even with the right fixed PIN.
    req.fixed_pin = Some("2468".into());
    let mut same_ip_new_fp = req.clone();
    same_ip_new_fp.browser.fingerprint = "other-fp".into();
    assert_eq!(
        request_from(
            &l,
            "@auth/enroll",
            Some(json!(same_ip_new_fp)),
            "198.51.100.50"
        )
        .await
        .status(),
        403
    );

    // Same fingerprint from a different IP is also banned.
    assert_eq!(
        request_from(&l, "@auth/enroll", Some(json!(req)), "198.51.100.51")
            .await
            .status(),
        403
    );

    // The 64-char key itself was never consumed, so a fresh unbanned client still succeeds.
    req.browser.fingerprint = "clean-fp".into();
    assert_eq!(
        request_from(&l, "@auth/enroll", Some(json!(req)), "198.51.100.52")
            .await
            .status(),
        200
    );
}
