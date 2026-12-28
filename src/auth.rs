use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::fmt;

type HmacSha256 = Hmac<Sha256>;

/// Why a webhook was refused, or a withdrawal could not be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MissingSecret,
    MissingHeaders,
    Stale,
    BadSignature,
    NotJson(String),
    BadField(&'static str),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::MissingSecret => f.write_str("missing secret"),
            AuthError::MissingHeaders => {
                f.write_str("missing X-Stego-Timestamp or X-Stego-Signature")
            }
            AuthError::Stale => f.write_str("timestamp too old or in the future"),
            AuthError::BadSignature => f.write_str("signature does not match"),
            AuthError::NotJson(e) => write!(f, "body is not a webhook event: {e}"),
            AuthError::BadField(n) => write!(f, "bad {n}"),
        }
    }
}

impl std::error::Error for AuthError {}

// ------------------------------------------------------------------ withdrawal authorization

fn field<'a>(name: &'static str, v: &'a str) -> Result<&'a str, AuthError> {
    if v.is_empty() || v.chars().any(|c| c == '|' || (c as u32) < 33) {
        return Err(AuthError::BadField(name));
    }
    Ok(v)
}

/// The exact string a withdrawal authorization signs: `v1|withdrawal_id|asset|to|destination_tag|amount`.
/// `amount` is whole base units as a decimal string (no leading zeros, not zero).
pub fn canonical_withdrawal(
    withdrawal_id: &str,
    asset: &str,
    to: &str,
    destination_tag: Option<u32>,
    amount: &str,
) -> Result<String, AuthError> {
    let ok_amount = !amount.is_empty()
        && !amount.starts_with('0')
        && amount.bytes().all(|b| b.is_ascii_digit());
    if !ok_amount {
        return Err(AuthError::BadField("amount"));
    }
    Ok(format!(
        "v1|{}|{}|{}|{}|{}",
        field("withdrawal_id", withdrawal_id)?,
        field("asset", asset)?,
        field("to", to)?,
        destination_tag.map(|t| t.to_string()).unwrap_or_default(),
        amount
    ))
}

/// Sign one withdrawal with your withdrawal secret (HMAC-SHA256, lowercase hex). `Client::create_withdrawal` does
/// this for you.
pub fn withdrawal_authorization(
    secret: &str,
    withdrawal_id: &str,
    asset: &str,
    to: &str,
    destination_tag: Option<u32>,
    amount: &str,
) -> Result<String, AuthError> {
    if secret.is_empty() {
        return Err(AuthError::MissingSecret);
    }
    let msg = canonical_withdrawal(withdrawal_id, asset, to, destination_tag, amount)?;
    let mut m = HmacSha256::new_from_slice(secret.as_bytes()).expect("any key length");
    m.update(msg.as_bytes());
    Ok(hex::encode(m.finalize().into_bytes()))
}

// ------------------------------------------------------------------ webhooks

/// One webhook event. `data` is left as JSON: use [`WebhookEvent::payment`] for `payment.*` events.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct WebhookEvent {
    pub event_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub created_at: String,
    pub data: serde_json::Value,
}

/// The data of `payment.*` events. Amounts are base units of `asset`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct PaymentEventData {
    pub payment_id: String,
    pub order_id: Option<String>,
    pub status: String,
    pub amount_usd: String,
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub amount: Option<String>,
    #[serde(default)]
    pub received: Option<String>,
    #[serde(default)]
    pub overpaid: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

impl WebhookEvent {
    /// True for `payment.paid` and `payment.paid_late`: the order is paid in full.
    pub fn is_paid(&self) -> bool {
        self.kind == "payment.paid" || self.kind == "payment.paid_late"
    }

    /// Decode `data` of a `payment.*` event.
    pub fn payment(&self) -> Result<PaymentEventData, serde_json::Error> {
        serde_json::from_value(self.data.clone())
    }
}

/// Default age limit for webhooks, seconds.
pub const WEBHOOK_TOLERANCE_SECS: u64 = 300;

/// Check a webhook against your webhook secret and return the event.
///
/// Pass the RAW body bytes and the two header values (`X-Stego-Timestamp`, `X-Stego-Signature`); `now` is the
/// current unix time in seconds (`None` = the system clock). Events can arrive more than once: dedupe by
/// `event_id`.
pub fn verify_webhook(
    raw_body: &[u8],
    timestamp: Option<&str>,
    signature: Option<&str>,
    secret: &str,
    now: Option<u64>,
) -> Result<WebhookEvent, AuthError> {
    verify_webhook_with_tolerance(
        raw_body,
        timestamp,
        signature,
        secret,
        now,
        WEBHOOK_TOLERANCE_SECS,
    )
}

/// [`verify_webhook`] with your own age limit.
pub fn verify_webhook_with_tolerance(
    raw_body: &[u8],
    timestamp: Option<&str>,
    signature: Option<&str>,
    secret: &str,
    now: Option<u64>,
    tolerance_secs: u64,
) -> Result<WebhookEvent, AuthError> {
    if secret.is_empty() {
        return Err(AuthError::MissingSecret);
    }
    let ts_str = timestamp.unwrap_or("").trim();
    let sig = signature.unwrap_or("").trim().to_ascii_lowercase();
    if ts_str.is_empty() || !ts_str.bytes().all(|b| b.is_ascii_digit()) || sig.is_empty() {
        return Err(AuthError::MissingHeaders);
    }
    let ts: u64 = ts_str.parse().map_err(|_| AuthError::MissingHeaders)?;
    let now = now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    if now.abs_diff(ts) > tolerance_secs {
        return Err(AuthError::Stale);
    }
    let sig_bytes = hex::decode(&sig).map_err(|_| AuthError::BadSignature)?;
    let mut m = HmacSha256::new_from_slice(secret.as_bytes()).expect("any key length");
    m.update(ts_str.as_bytes());
    m.update(b".");
    m.update(raw_body);
    m.verify_slice(&sig_bytes)
        .map_err(|_| AuthError::BadSignature)?; // constant time
    serde_json::from_slice(raw_body).map_err(|e| AuthError::NotJson(e.to_string()))
}
