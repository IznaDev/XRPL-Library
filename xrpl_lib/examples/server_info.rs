use xrpl_lib::*;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    //connect_xrpl_api().await?;

    //let wallet = generate_wallet().await?;
    //println!("✅ Wallet: {:?}", wallet);

    //fund_wallet_from_faucet(&wallet.address).await?;
    //create_trust_line().await?;
    create_trust_line(
        &xrpl_fields::TrustSet {
            transaction_type: xrpl_fields::TRANSACTION_TYPE,
            flags: 0,
            sequence: 1,
            limit_amount: xrpl_fields::IssuedAmount {
                value: "1000".to_string(),
                currency: "USD".to_string(),
                issuer_address: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_string(),
            },
            fee: 10,
            account: "rpvLKKCQRhwkr81KzpYMpBfkGeX5SaqZS2".to_string(),
            signing_pub_key: vec![],
            txn_signature: vec![],
        },
        "e44d9af30e6cc0e9ab81e69e746bad76e33394d38866a2eb4f2ef03da691309b".to_string(),
    )
    .await?;
    Ok(())
}
