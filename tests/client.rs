#![cfg(feature = "client")]
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use stegopay::{Client, CreatePayment, CreateWithdrawal, Error};

/// A one-request HTTP server: answers `status` + `body`, sends back what it received.
fn serve(
    status: u16,
    body: &'static str,
) -> (String, mpsc::Receiver<(String, Vec<String>, String)>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let mut headers = Vec::new();
        let mut len = 0;
        loop {
            let mut h = String::new();
            r.read_line(&mut h).unwrap();
            let h = h.trim_end().to_string();
            if h.is_empty() {
                break;
            }
            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap();
            }
            headers.push(h);
        }
        let mut b = vec![0; len];
        r.read_exact(&mut b).unwrap();
        write!(s, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        tx.send((
            line.trim_end().to_string(),
            headers,
            String::from_utf8(b).unwrap(),
        ))
        .unwrap();
    });
    (url, rx)
}

#[tokio::test]
async fn create_payment_sends_key_and_body() {
    let (url, rx) = serve(
        200,
        r#"{"payment_id":"pay_1","order_id":"o1","status":"open","amount_usd":"49.99","checkout_url":"https://x/c/pay_1"}"#,
    );
    let c = Client::new("stego_test_abc", format!("{url}/")).unwrap();
    assert!(c.test_mode());
    let p = c
        .create_payment(&CreatePayment::usd("49.99").order_id("o1"))
        .await
        .unwrap();
    assert_eq!(p.checkout_url, "https://x/c/pay_1");
    let (line, headers, body) = rx.recv().unwrap();
    assert_eq!(line, "POST /v1/payments HTTP/1.1");
    assert!(headers
        .iter()
        .any(|h| h == "authorization: Bearer stego_test_abc"));
    assert!(headers
        .iter()
        .any(|h| h.starts_with("user-agent: stegopay-rust/")));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"amount_usd":"49.99","order_id":"o1"})
    );
}

#[test]
fn appearance_is_sent_only_when_set() {
    let look = serde_json::json!({"accent": "#2340c7", "logo": null});
    let p = CreatePayment::usd("1.00").appearance(look.clone());
    assert_eq!(
        serde_json::to_value(p).unwrap(),
        serde_json::json!({"amount_usd": "1.00", "appearance": look})
    );
}

#[tokio::test]
async fn errors_read_detail_or_error() {
    for (reply, want) in [
        (r#"{"detail":"not found"}"#, "not found"),
        (r#"{"error":"unknown asset"}"#, "unknown asset"),
        ("oops", "HTTP 400"),
    ] {
        let (url, _rx) = serve(400, reply);
        let c = Client::new("stego_test_abc", url).unwrap();
        match c.get_payment("pay/1").await {
            Err(Error::Api {
                status: 400,
                message,
                ..
            }) => assert_eq!(message, want),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn get_payment_escapes_the_id() {
    let (url, rx) = serve(
        200,
        r#"{"payment_id":"pay/1","order_id":null,"status":"open","amount_usd":"1.00","checkout_url":"u"}"#,
    );
    Client::new("k", url)
        .unwrap()
        .get_payment("pay/1")
        .await
        .unwrap();
    assert_eq!(rx.recv().unwrap().0, "GET /v1/payments/pay%2F1 HTTP/1.1");
}

#[tokio::test]
async fn create_withdrawal_signs_the_request() {
    let (url, rx) = serve(
        200,
        r#"{"withdrawal_id":"w_1002","status":"pending","amount":"1000000"}"#,
    );
    let c = Client::new("stego_test_abc", url).unwrap();
    let w = CreateWithdrawal {
        withdrawal_id: "w_1002".into(),
        asset: "XRP".into(),
        to: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe".into(),
        amount: "1000000".into(),
        destination_tag: Some(12345),
        customer_id: None,
    };
    let out = c
        .create_withdrawal(&w, Some("wsec_vector_secret_0123456789abcdef"))
        .await
        .unwrap();
    assert_eq!(out.status, "pending");
    let body: serde_json::Value = serde_json::from_str(&rx.recv().unwrap().2).unwrap();
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/fixtures/withdrawal-vectors.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(body["authorization"], v["cases"][1]["authorization"]);
    assert_eq!(body["destination_tag"], 12345);
    let bad = CreateWithdrawal {
        amount: "1.5".into(),
        ..w
    };
    assert!(matches!(
        c.create_withdrawal(&bad, Some("s")).await,
        Err(Error::Auth(_))
    ));
}
