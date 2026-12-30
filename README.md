# stegopay (Rust)

Rust client for [StegoPay](https://stegopay.com): crypto checkout, deposit addresses and withdrawals where you keep
the keys. Async (reqwest + rustls).

```toml
[dependencies]
stegopay = "0.2"
# just webhook verification and withdrawal signing, no HTTP client:
# stegopay = { version = "0.2", default-features = false }
```

Environment: `STEGOPAY_API_KEY`, `STEGOPAY_WEBHOOK_SECRET`, and `STEGOPAY_WITHDRAWAL_SECRET` if you send
payouts. `STEGOPAY_API_URL` is optional (default `https://api.stegopay.com`).

```rust
use stegopay::{Client, CreatePayment, CreateWithdrawal};

let client = Client::from_env()?;
let p = client.create_payment(&CreatePayment::usd("49.99").order_id("o_1")).await?;
// redirect the customer to p.checkout_url
// optional: .appearance(serde_json::json!({"accent": "#2340c7", "theme": "dark"})) changes how this checkout looks

let addr = client.deposit_address("user_42", "USDT-TRON").await?;
let w = client.create_withdrawal(&CreateWithdrawal {
    withdrawal_id: "wd_1001".into(), asset: "USDT-TRON".into(), to: "T...".into(),
    amount: "25000000".into(), ..Default::default() // 25 USDT in base units
}, None).await?; // signed with STEGOPAY_WITHDRAWAL_SECRET, which StegoPay never sees
```

Webhooks (any framework: pass the raw body and the two headers):

```rust
let event = stegopay::verify_webhook(
    &raw_body,
    headers.get("x-stego-timestamp").and_then(|v| v.to_str().ok()),
    headers.get("x-stego-signature").and_then(|v| v.to_str().ok()),
    &std::env::var("STEGOPAY_WEBHOOK_SECRET")?,
    None,
)?; // answer 400 on Err
if event.is_paid() {
    let d = event.payment()?;
    mark_paid(d.order_id, d.payment_id).await?; // idempotent: events can repeat
}
```

Going live also needs your own signer: see https://api.stegopay.com/agent.md. MIT licence.
