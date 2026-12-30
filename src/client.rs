use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

use crate::auth::{withdrawal_authorization, AuthError};

/// Anything that went wrong talking to StegoPay.
#[derive(Debug)]
pub enum Error {
    /// The API answered with a non-2xx status.
    Api {
        status: u16,
        message: String,
        body: String,
    },
    /// Network, TLS or decoding trouble.
    Http(reqwest::Error),
    /// Missing configuration or a bad argument, caught before any request.
    Config(String),
    /// The withdrawal could not be signed.
    Auth(AuthError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Api {
                status, message, ..
            } => write!(f, "stegopay: {message} (HTTP {status})"),
            Error::Http(e) => write!(f, "stegopay: {e}"),
            Error::Config(m) => write!(f, "stegopay: {m}"),
            Error::Auth(e) => write!(f, "stegopay: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Http(e)
    }
}

impl From<AuthError> for Error {
    fn from(e: AuthError) -> Self {
        Error::Auth(e)
    }
}

/// The StegoPay API client. Cheap to clone; share one.
#[derive(Clone)]
pub struct Client {
    api_key: String,
    base_url: String,
    http: reqwest::Client,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field("test_mode", &self.test_mode())
            .finish()
    }
}

/// Parameters for [`Client::create_payment`]. `amount_usd` is a string with at most 2 decimals.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CreatePayment {
    pub amount_usd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Limit the coins offered, e.g. `["USDT-TRON", "USDC-BASE"]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assets: Option<Vec<String>>,
    /// See [`CreatePayment::appearance`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appearance: Option<serde_json::Value>,
}

impl CreatePayment {
    pub fn usd(amount: impl Into<String>) -> Self {
        CreatePayment {
            amount_usd: amount.into(),
            ..Default::default()
        }
    }
    /// Your own order id. The same order id and amount again returns the same payment, so retrying is safe.
    pub fn order_id(mut self, id: impl Into<String>) -> Self {
        self.order_id = Some(id.into());
        self
    }
    pub fn description(mut self, d: impl Into<String>) -> Self {
        self.description = Some(d.into());
        self
    }
    pub fn success_url(mut self, u: impl Into<String>) -> Self {
        self.success_url = Some(u.into());
        self
    }
    pub fn cancel_url(mut self, u: impl Into<String>) -> Self {
        self.cancel_url = Some(u.into());
        self
    }
    pub fn assets<I: IntoIterator<Item = S>, S: Into<String>>(mut self, a: I) -> Self {
        self.assets = Some(a.into_iter().map(Into::into).collect());
        self
    }
    /// How this checkout looks, on top of the design saved in the dashboard: `logo` (https URL), `accent` and
    /// `background` (`"#rrggbb"`), `theme`, `font`, `radius` (0 to 24), `layout` and `panel`. `null` means the default.
    pub fn appearance(mut self, look: serde_json::Value) -> Self {
        self.appearance = Some(look);
        self
    }
}

/// A hosted-checkout payment. Amounts are base units of `asset`, as strings.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Payment {
    pub payment_id: String,
    pub order_id: Option<String>,
    pub status: String,
    pub amount_usd: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub amount: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub destination_tag: Option<String>,
    #[serde(default)]
    pub received: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    pub checkout_url: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub paid_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// A customer's permanent deposit address for one asset.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Address {
    pub customer_id: String,
    pub asset: String,
    pub network: String,
    pub address: String,
    #[serde(default)]
    pub destination_tag: Option<String>,
}

/// Parameters for [`Client::create_withdrawal`]. `amount` is base units of `asset` as a decimal string.
#[derive(Debug, Clone, Default)]
pub struct CreateWithdrawal {
    /// Your own id: the same id is never paid twice.
    pub withdrawal_id: String,
    pub asset: String,
    pub to: String,
    pub amount: String,
    /// XRP only.
    pub destination_tag: Option<u32>,
    pub customer_id: Option<String>,
}

/// A payout to an outside address.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Withdrawal {
    pub withdrawal_id: String,
    #[serde(default)]
    pub customer_id: Option<String>,
    #[serde(default)]
    pub asset: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    pub amount: String,
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default)]
    pub fee: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// Used by [`Client::from_env`] when `STEGOPAY_API_URL` is unset or empty.
pub const DEFAULT_BASE_URL: &str = "https://api.stegopay.com";

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Client {
    /// Make a client with an explicit key and API URL (e.g. `https://api.stegopay.com`).
    pub fn new(api_key: impl Into<String>, base_url: impl Into<String>) -> Result<Self, Error> {
        let api_key = api_key.into();
        let base_url = base_url.into().trim_end_matches('/').to_string();
        if api_key.is_empty() {
            return Err(Error::Config("missing API key".into()));
        }
        if base_url.is_empty() {
            return Err(Error::Config("missing base URL".into()));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(format!("stegopay-rust/{}", crate::VERSION))
            .build()?;
        Ok(Client {
            api_key,
            base_url,
            http,
        })
    }

    /// Make a client from `STEGOPAY_API_KEY`, and `STEGOPAY_API_URL` if set (default [`DEFAULT_BASE_URL`]).
    pub fn from_env() -> Result<Self, Error> {
        Self::new(
            env("STEGOPAY_API_KEY")
                .ok_or_else(|| Error::Config("missing STEGOPAY_API_KEY".into()))?,
            env("STEGOPAY_API_URL").unwrap_or_else(|| DEFAULT_BASE_URL.into()),
        )
    }

    /// True for a `stego_test_` key: nothing moves real money.
    pub fn test_mode(&self) -> bool {
        self.api_key.starts_with("stego_test_")
    }

    /// Send one request and decode the JSON answer. Public for endpoints this crate doesn't wrap yet.
    pub async fn request<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<T, Error> {
        let mut rb = self
            .http
            .request(method, format!("{}{}", self.base_url, path))
            .bearer_auth(&self.api_key);
        if !query.is_empty() {
            rb = rb.query(query);
        }
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let res = rb.send().await?;
        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            let v: serde_json::Value =
                serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
            let message = v
                .get("detail")
                .and_then(|d| d.as_str())
                .or_else(|| v.get("error").and_then(|d| d.as_str()))
                .map(str::to_string)
                .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
            return Err(Error::Api {
                status: status.as_u16(),
                message,
                body: text,
            });
        }
        serde_json::from_str(&text).map_err(|e| Error::Config(format!("unexpected answer: {e}")))
    }

    /// Create a hosted-checkout payment; send the customer to `checkout_url`.
    pub async fn create_payment(&self, p: &CreatePayment) -> Result<Payment, Error> {
        if p.amount_usd.is_empty() {
            return Err(Error::Config("amount_usd is required".into()));
        }
        self.request(reqwest::Method::POST, "/v1/payments", &[], Some(p))
            .await
    }

    pub async fn get_payment(&self, payment_id: &str) -> Result<Payment, Error> {
        self.request::<_, ()>(
            reqwest::Method::GET,
            &format!("/v1/payments/{}", escape(payment_id)),
            &[],
            None,
        )
        .await
    }

    /// List payments, newest first. `status` filters (e.g. `"paid"`); `limit` caps the count.
    pub async fn list_payments(
        &self,
        status: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Vec<Payment>, Error> {
        let mut q = Vec::new();
        if let Some(s) = status {
            q.push(("status", s.to_string()));
        }
        if let Some(l) = limit {
            q.push(("limit", l.to_string()));
        }
        self.request::<_, ()>(reqwest::Method::GET, "/v1/payments", &q, None)
            .await
    }

    /// The customer's deposit address for `asset` (e.g. `"USDT-TRON"`), made on first use.
    pub async fn deposit_address(&self, customer_id: &str, asset: &str) -> Result<Address, Error> {
        let body = serde_json::json!({ "customer_id": customer_id, "asset": asset });
        self.request(reqwest::Method::POST, "/v1/addresses", &[], Some(&body))
            .await
    }

    /// Send a withdrawal, signed with your withdrawal secret (`None` = `STEGOPAY_WITHDRAWAL_SECRET`). StegoPay
    /// never sees the secret; your signer refuses any withdrawal whose signature doesn't match.
    pub async fn create_withdrawal(
        &self,
        w: &CreateWithdrawal,
        secret: Option<&str>,
    ) -> Result<Withdrawal, Error> {
        let secret = match secret {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => env("STEGOPAY_WITHDRAWAL_SECRET")
                .ok_or_else(|| Error::Config("missing STEGOPAY_WITHDRAWAL_SECRET".into()))?,
        };
        let authorization = withdrawal_authorization(
            &secret,
            &w.withdrawal_id,
            &w.asset,
            &w.to,
            w.destination_tag,
            &w.amount,
        )?;
        let mut body = serde_json::json!({
            "withdrawal_id": w.withdrawal_id, "asset": w.asset, "to": w.to, "amount": w.amount,
            "authorization": authorization,
        });
        if let Some(t) = w.destination_tag {
            body["destination_tag"] = t.into();
        }
        if let Some(c) = &w.customer_id {
            body["customer_id"] = c.clone().into();
        }
        self.request(reqwest::Method::POST, "/v1/withdrawals", &[], Some(&body))
            .await
    }

    pub async fn get_withdrawal(&self, withdrawal_id: &str) -> Result<Withdrawal, Error> {
        self.request::<_, ()>(
            reqwest::Method::GET,
            &format!("/v1/withdrawals/{}", escape(withdrawal_id)),
            &[],
            None,
        )
        .await
    }
}
