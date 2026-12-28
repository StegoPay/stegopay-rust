use serde::Deserialize;
use stegopay::{canonical_withdrawal, verify_webhook, withdrawal_authorization, AuthError};

#[derive(Deserialize)]
struct WebhookCase {
    body: String,
    timestamp: u64,
    signature: String,
}
#[derive(Deserialize)]
struct WebhookVectors {
    secret: String,
    cases: Vec<WebhookCase>,
}
#[derive(Deserialize)]
struct WCase {
    withdrawal_id: String,
    asset: String,
    to: String,
    destination_tag: Option<i64>,
    amount: String,
    #[serde(default)]
    canonical: String,
    #[serde(default)]
    authorization: String,
    #[serde(default)]
    why: String,
}
#[derive(Deserialize)]
struct WVectors {
    secret: String,
    cases: Vec<WCase>,
    invalid: Vec<WCase>,
}

fn load<T: for<'a> Deserialize<'a>>(name: &str) -> T {
    let p = format!("{}/../fixtures/{}", env!("CARGO_MANIFEST_DIR"), name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn accepts_engine_signatures() {
    let v: WebhookVectors = load("webhook-vectors.json");
    for c in &v.cases {
        let ts = c.timestamp.to_string();
        let e = verify_webhook(
            c.body.as_bytes(),
            Some(&ts),
            Some(&c.signature.to_uppercase()),
            &v.secret,
            Some(c.timestamp + 10),
        )
        .unwrap();
        let want: serde_json::Value = serde_json::from_str(&c.body).unwrap();
        assert_eq!(e.event_id, want["event_id"]);
        assert_eq!(e.kind, want["type"]);
    }
    let c = &v.cases[0];
    let e = verify_webhook(
        c.body.as_bytes(),
        Some(&c.timestamp.to_string()),
        Some(&c.signature),
        &v.secret,
        Some(c.timestamp),
    )
    .unwrap();
    assert!(e.is_paid());
    let p = e.payment().unwrap();
    assert_eq!(p.order_id.as_deref(), Some("o1"));
    assert_eq!(p.amount_usd, "49.99");
}

#[test]
fn refuses_forged_and_stale() {
    let v: WebhookVectors = load("webhook-vectors.json");
    let c = &v.cases[0];
    let ts = c.timestamp.to_string();
    let now = Some(c.timestamp);
    let tampered = c.body.replace("49.99", "4999.00");
    assert_eq!(
        verify_webhook(
            tampered.as_bytes(),
            Some(&ts),
            Some(&c.signature),
            &v.secret,
            now
        ),
        Err(AuthError::BadSignature)
    );
    assert_eq!(
        verify_webhook(
            c.body.as_bytes(),
            Some(&ts),
            Some(&c.signature),
            "whsec_other",
            now
        ),
        Err(AuthError::BadSignature)
    );
    assert_eq!(
        verify_webhook(
            c.body.as_bytes(),
            Some(&ts),
            Some(&c.signature),
            &v.secret,
            Some(c.timestamp + 301)
        ),
        Err(AuthError::Stale)
    );
    assert_eq!(
        verify_webhook(
            c.body.as_bytes(),
            Some(&ts),
            Some(&c.signature),
            &v.secret,
            Some(c.timestamp - 301)
        ),
        Err(AuthError::Stale)
    );
    let ts1 = (c.timestamp + 1).to_string();
    assert_eq!(
        verify_webhook(
            c.body.as_bytes(),
            Some(&ts1),
            Some(&c.signature),
            &v.secret,
            now
        ),
        Err(AuthError::BadSignature)
    );
    assert_eq!(
        verify_webhook(c.body.as_bytes(), None, Some(&c.signature), &v.secret, now),
        Err(AuthError::MissingHeaders)
    );
    assert_eq!(
        verify_webhook(
            c.body.as_bytes(),
            Some("-1"),
            Some(&c.signature),
            &v.secret,
            now
        ),
        Err(AuthError::MissingHeaders)
    );
    assert_eq!(
        verify_webhook(c.body.as_bytes(), Some(&ts), Some("zz"), &v.secret, now),
        Err(AuthError::BadSignature)
    );
    assert_eq!(
        verify_webhook(c.body.as_bytes(), Some(&ts), Some(&c.signature), "", now),
        Err(AuthError::MissingSecret)
    );
}

#[test]
fn withdrawal_authorization_matches_engine() {
    let v: WVectors = load("withdrawal-vectors.json");
    for c in &v.cases {
        let tag = c.destination_tag.map(|t| t as u32);
        assert_eq!(
            canonical_withdrawal(&c.withdrawal_id, &c.asset, &c.to, tag, &c.amount).unwrap(),
            c.canonical
        );
        assert_eq!(
            withdrawal_authorization(&v.secret, &c.withdrawal_id, &c.asset, &c.to, tag, &c.amount)
                .unwrap(),
            c.authorization
        );
    }
    for c in &v.invalid {
        let tag = match c.destination_tag {
            Some(t) if !(0..=u32::MAX as i64).contains(&t) => continue, // Option<u32> can't hold it
            t => t.map(|t| t as u32),
        };
        assert!(
            canonical_withdrawal(&c.withdrawal_id, &c.asset, &c.to, tag, &c.amount).is_err(),
            "{}",
            c.why
        );
    }
    assert_eq!(
        withdrawal_authorization("", "w", "ETH", "0x1", None, "1"),
        Err(AuthError::MissingSecret)
    );
}
