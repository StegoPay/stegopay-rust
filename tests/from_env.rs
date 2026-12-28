#![cfg(feature = "client")]
//! In its own file (its own process), because it changes environment variables.
use stegopay::{Client, CreatePayment};

#[tokio::test]
async fn from_env_needs_a_key_and_defaults_the_url() {
    std::env::remove_var("STEGOPAY_API_KEY");
    std::env::remove_var("STEGOPAY_API_URL");
    assert!(Client::from_env().is_err());
    std::env::set_var("STEGOPAY_API_KEY", "k");
    assert_eq!(stegopay::DEFAULT_BASE_URL, "https://api.stegopay.com");
    assert!(Client::from_env().is_ok());
    std::env::set_var("STEGOPAY_API_URL", "http://127.0.0.1:1"); // nothing listens here
    let e = Client::from_env()
        .unwrap()
        .create_payment(&CreatePayment::usd("1.00"))
        .await;
    assert!(e.unwrap_err().to_string().contains("127.0.0.1:1"));
}
