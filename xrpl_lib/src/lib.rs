use ::reqwest::Client;
use anyhow::*;
use hex::encode;
use rand::RngCore;
use ripemd::Ripemd160;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
pub mod xrpl_fields;

const ENDPOINT_URL: &str = "https://s.altnet.rippletest.net:51234";
const FAUCET_URL: &str = "https://faucet.devnet.rippletest.net/accounts";

const SEED_LENGTH: usize = 16;

const SECP256K1_SEED_PREFIX: &[u8] = &[0x21];

#[derive(Debug)]
pub struct XRPLWallet {
    pub seed: String,
    pub address: String,
    pub private_key: String,
    pub public_key: String,
    pub sequence: u32,
}

pub async fn connect_xrpl_api() -> Result<(), anyhow::Error> {
    let client = Client::new();

    let body = json!({
        "method": "server_info",
        "params": [],

    });
    let response = client
        .post(ENDPOINT_URL)
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await?;

    let response_body = response.json::<Value>().await?;
    println!(
        "✅ Server info: {}",
        serde_json::to_string_pretty(&response_body)?
    );

    Ok(())
}

fn generate_seed() -> Result<String, anyhow::Error> {
    let mut entropy = [0u8; SEED_LENGTH];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut entropy);

    let mut seed_payload = Vec::new();
    seed_payload.extend_from_slice(SECP256K1_SEED_PREFIX);
    seed_payload.extend_from_slice(&entropy);

    // let xrpl_alphabet = bs58::alphabet::Alphabet::new(XRPL_ALPHABET.as_bytes());

    let seed = bs58::encode(seed_payload)
        .with_alphabet(&bs58::Alphabet::RIPPLE)
        .with_check()
        .into_string();

    Ok(seed)
}

fn generate_classic_address(public_key: &PublicKey) -> Result<String, anyhow::Error> {
    let public_key_bytes = public_key.serialize();
    let mut hasher = Sha256::new();
    hasher.update(&public_key_bytes);
    let hash = hasher.finalize();

    let mut ripemd_hasher = Ripemd160::new();
    ripemd_hasher.update(&hash);
    let ripemd_hash = ripemd_hasher.finalize();

    let mut address_playload = vec![0x00];
    address_playload.extend_from_slice(&ripemd_hash);
    let address = bs58::encode(address_playload)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .with_check()
        .into_string();

    Ok(address)
}

fn decode_seed_secp256k1(seed: &str) -> Result<[u8; SEED_LENGTH], anyhow::Error> {
    let decoded_seed = bs58::decode(seed)
        .with_alphabet(&bs58::Alphabet::RIPPLE)
        .with_check(None)
        .into_vec()
        .map_err(|e| anyhow::anyhow!("Failed to decode SECP256K1 seed: {}", e))?;

    if decoded_seed.is_empty() || decoded_seed[0] != 0x21 {
        return Err(anyhow::anyhow!("Invalid SECP256K1 seed prefix"));
    }
    let entropy_slice = &decoded_seed[1..];
    if entropy_slice.len() != SEED_LENGTH {
        return Err(anyhow::anyhow!("Invalid SECP256K1 seed length"));
    }
    let mut entropy = [0u8; SEED_LENGTH];
    entropy.copy_from_slice(entropy_slice);

    Ok(entropy)
}

pub async fn derive_wallet_from_seed(seed: &str) -> Result<XRPLWallet, anyhow::Error> {
    let entropy = decode_seed_secp256k1(seed)?;

    let mut hasher = Sha512::new();
    hasher.update(&entropy);
    let hash = hasher.finalize();

    let mut private_key_bytes = [0u8; 32];
    private_key_bytes.copy_from_slice(&hash[..32]);

    let secp = Secp256k1::new();
    let private_key = SecretKey::from_byte_array(private_key_bytes)?;
    let public_key = PublicKey::from_secret_key(&secp, &private_key);

    let address = generate_classic_address(&public_key)?;

    Ok(XRPLWallet {
        seed: seed.to_string(),
        address: address,
        private_key: encode(private_key_bytes),
        public_key: public_key.to_string(),
        sequence: 0,
    })
}

pub async fn generate_wallet() -> Result<XRPLWallet, anyhow::Error> {
    let seed = generate_seed()?;
    let wallet = derive_wallet_from_seed(&seed).await?;

    Ok(wallet)
}

pub async fn fund_wallet_from_faucet(wallet_address: &str) -> Result<(), anyhow::Error> {
    let client = Client::new();

    let body = json!({
        "destination":wallet_address,
        "xrpAmount":"1000"
    });

    let response = client
        .post(FAUCET_URL)
        .header("Content-type", "application/json")
        .json(&body)
        .send()
        .await?;

    let status = response.status();
    let response_body = response.json::<Value>().await?;

    if status.is_success() {
        println!("Wallet funded successfully");
        println!(
            "Response Faucet: {}",
            serde_json::to_string_pretty(&response_body)?
        );
    } else {
        println!("Failed to fund wallet: {}", status);
        println!(
            "Response Faucet: {}",
            serde_json::to_string_pretty(&response_body)?
        );
        return Err(anyhow::anyhow!("Failed to fund wallet"));
    }

    Ok(())
}

pub async fn create_trust_line(
    trust_set: &xrpl_fields::TrustSet,
    private_key: String,
) -> Result<(), anyhow::Error> {
    let body = json!({
      "method": "submit",
      "params": [
        {
          "tx_blob": xrpl_fields::encode_trust_set(
            trust_set,
            private_key.to_string()
          )?
        }
      ]
    });

    let client = Client::new();

    let response = client
        .post(ENDPOINT_URL)
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await?;

    let response_body = response.json::<Value>().await?;

    println!(
        "Response Trust Line: {}",
        serde_json::to_string_pretty(&response_body)?
    );

    Ok(())
}
