//! StegoPay for Rust: non-custodial crypto checkout, deposit addresses and withdrawals.
//!
//! ```no_run
//! # #[cfg(feature = "client")]
//! # async fn run() -> Result<(), stegopay::Error> {
//! let client = stegopay::Client::from_env()?; // STEGOPAY_API_KEY, STEGOPAY_API_URL
//! let p = client.create_payment(&stegopay::CreatePayment::usd("49.99").order_id("o_1")).await?;
//! println!("send the customer to {}", p.checkout_url);
//! # Ok(()) }
//! ```
//!
//! Mark orders paid from the `payment.paid` webhook, checked with [`verify_webhook`]. Withdrawals are signed with
//! your withdrawal secret ([`withdrawal_authorization`]), which StegoPay never sees: your own signer checks it.
//!
//! Server-side only: it needs your secret API key. Turn off the default `client` feature to get just the webhook
//! and withdrawal-signing helpers without an HTTP stack.

mod auth;
#[cfg(feature = "client")]
mod client;

pub use auth::*;
#[cfg(feature = "client")]
pub use client::*;

/// Version of this crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
