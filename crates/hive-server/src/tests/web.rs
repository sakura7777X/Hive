use super::*;
use hive_crypto::proofs::{new_web_key64, web_login_hash, web_login_token, web_proof};
use hive_proto::{
    SignatureBytes,
    invite::WebInvite,
    ui::{BrowserInfo, Viewer, WebChallenge, WebEnrollBody, WebLoginBody, web_login_message},
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};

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
    assert!(
        desk(
            &mut ws,
            a,
            Action::WebInvite,
            json!({"invite":a.key.sign(&i)})
        )
        .await
    );
    let mut req = WebEnrollBody {
        pubkey: key.clone(),
        proof: web_proof(&secret, &id, &key),
        login_token: token,
        pin: "1357".into(),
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
            json!({"pubkey":key,"ip":"127.0.0.1","fingerprint":"test"})
        )
        .await
    );
    assert_eq!(login(&l, &sk, &key, "1357").await.status(), 200);
}
