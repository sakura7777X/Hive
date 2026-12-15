use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use hive_crypto::{
    proofs::{new_web_key64, web_login_hash, web_login_token, web_proof},
    sha256_hex,
};
use hive_proto::{
    SignatureBytes, Signed, SignedType,
    envelope::{Envelope, Reply, WebInviteResult, WebUnbanParams},
    invite::WebInvite,
    signed::signing_input,
    ui::{BrowserInfo, Viewer, WebChallenge, WebEnrollBody, WebLoginBody, web_login_message},
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};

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
        "/_p/wrong/ui/v1/me",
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

async fn relay_files(l: &Lab, ws: &mut Socket, sk: &SigningKey, key: &PublicKey, cookie: &str) {
    let id: DeviceId = "browser".parse().unwrap();
    let chain = l.device(&id).await.chain;
    let bytes = b"transfer-test";
    let hash = sha256_hex(bytes);
    for action in [Action::FilesPut, Action::FilesGet] {
        let put = action == Action::FilesPut;
        let env = Envelope {
            v: 1,
            id: new_nonce(),
            from: id.clone(),
            to: Recipient::Device(l.a.id().clone()),
            action,
            params: json!({"folder":{"kind":"public"},"path":"test","size":bytes.len(),"sha256":hash}),
            issued_at: now(),
            expires_at: now() + 60,
            grant: None,
            body_sha256: put.then(|| hash.clone()),
        };
        let raw = serde_json::to_vec(&env).unwrap();
        let sig: Signature = sk.sign(&signing_input(Envelope::DOMAIN, &raw));
        let letter = Letter {
            chain: chain.clone(),
            envelope: Signed::from_parts(
                &raw,
                key.clone(),
                SignatureBytes(sig.to_bytes().to_vec()),
            ),
        };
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
                    .reply(&id, &env.id, Ok(json!({"size":bytes.len()})), now());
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
                hive_crypto::verify_reply(&reply, &l.a.key.public(), &env.id)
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
