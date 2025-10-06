use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256, Sha512};

#[derive(Debug)]
pub struct IssuedCurrency {
    pub value: String,
    pub currency: String,
    pub issuer_address: String,
}

#[derive(Debug)]
pub struct IssuedAmount {
    pub value: String,
    pub currency: String,
    pub issuer_address: String,
}

#[derive(Debug, Copy, Clone)]
pub struct XRPLField {
    pub type_field: FieldType,
    pub field_id: u8,
}

#[derive(Debug)]
pub struct TrustSet {
    pub transaction_type: XRPLField,
    pub flags: u32,
    pub sequence: u32,
    pub limit_amount: IssuedAmount,
    pub fee: u64,
    pub account: String,
    pub signing_pub_key: Vec<u8>,
    pub txn_signature: Vec<u8>,
}
#[repr(u8)]
#[derive(Debug, Copy, Clone)]
enum FieldType {
    UInt16 = 1,
    UInt32 = 2,

    Amount = 6,
    VL = 7,
    Account = 8,
}

pub const TRANSACTION_TYPE: XRPLField = XRPLField {
    type_field: FieldType::UInt16,
    field_id: 2,
};
pub const FLAGS: XRPLField = XRPLField {
    type_field: FieldType::UInt32,
    field_id: 2,
};
pub const SEQUENCE: XRPLField = XRPLField {
    type_field: FieldType::UInt32,
    field_id: 4,
};
pub const FEE: XRPLField = XRPLField {
    type_field: FieldType::Amount,
    field_id: 8,
};
pub const SIGNING_PUB_KEY: XRPLField = XRPLField {
    type_field: FieldType::VL,
    field_id: 3,
};
pub const TXN_SIGNATURE: XRPLField = XRPLField {
    type_field: FieldType::VL,
    field_id: 4,
};
pub const ACCOUNT: XRPLField = XRPLField {
    type_field: FieldType::Account,
    field_id: 1,
};

pub const AMOUNT: XRPLField = XRPLField {
    type_field: FieldType::Amount,
    field_id: 1,
};
pub const DESTINATION: XRPLField = XRPLField {
    type_field: FieldType::Account,
    field_id: 3,
};
pub const LIMIT_AMOUNT: XRPLField = XRPLField {
    type_field: FieldType::Amount,
    field_id: 3,
};
pub const ISSUER: XRPLField = XRPLField {
    type_field: FieldType::Account,
    field_id: 4,
};

const fn field_encode(xrpl_field: &XRPLField) -> u32 {
    ((xrpl_field.type_field as u32) << 16) | (xrpl_field.field_id as u32)
}

fn encode_field_header(buffer: &mut Vec<u8>, &xrpl_field: &XRPLField) -> Result<(), anyhow::Error> {
    let type_field = xrpl_field.type_field;
    let id_field = xrpl_field.field_id;

    if (type_field as u8) == 0 || id_field == 0 {
        return Err(anyhow::anyhow!(
            "Invalid field, must be greater than 0 : type: {:?}, id: {}",
            type_field,
            id_field
        ));
    }

    if (type_field as u8) < 16 {
        if id_field < 16 {
            buffer.push(((type_field as u8) << 4) | id_field);
        } else {
            buffer.push((type_field as u8) << 4);
            buffer.push(id_field);
        }
    } else {
        if id_field < 16 {
            buffer.push(id_field);
            buffer.push(type_field as u8);
        } else {
            buffer.push(0);
            buffer.push(id_field);
            buffer.push(type_field as u8);
        }
    }

    Ok(())
}

fn encode_variable_length(buffer: &mut Vec<u8>, length: usize) -> Result<(), anyhow::Error> {
    if length < 192 {
        buffer.push(length as u8);
    } else if length < 12288 {
        let diff = length - 192;
        buffer.push(192 + (diff >> 8) as u8);
        buffer.push((diff & 0xFF) as u8);
    } else {
        let diff = length - 12288;
        buffer.push(241 + (diff >> 16) as u8);
        buffer.push(((diff >> 8) & 0xFF) as u8);
        buffer.push((diff & 0xFF) as u8);
    }

    Ok(())
}

fn encode_uint16(
    buffer: &mut Vec<u8>,
    xrpl_field: &XRPLField,
    value: u16,
) -> Result<(), anyhow::Error> {
    encode_field_header(buffer, xrpl_field)?;
    buffer.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn encode_uint32(
    buffer: &mut Vec<u8>,
    xrpl_field: &XRPLField,
    value: u32,
) -> Result<(), anyhow::Error> {
    encode_field_header(buffer, xrpl_field)?;
    buffer.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn encode_fee(
    buffer: &mut Vec<u8>,
    xrpl_field: &XRPLField,
    drops: u64,
) -> Result<(), anyhow::Error> {
    encode_field_header(buffer, xrpl_field)?;
    buffer.extend_from_slice(&encode_xrp_amount(drops));
    Ok(())
}

fn encode_xrp_amount(drops: u64) -> [u8; 8] {
    let encoded = drops | 0x4000000000000000u64;
    encoded.to_be_bytes()
}

fn encode_VL(
    buffer: &mut Vec<u8>,
    xrpl_field: &XRPLField,
    value: &[u8],
) -> Result<(), anyhow::Error> {
    encode_field_header(buffer, xrpl_field)?;
    encode_variable_length(buffer, value.len())?;
    buffer.extend_from_slice(value);
    Ok(())
}

fn encode_currency(buffer: &mut Vec<u8>, currency: &str) -> Result<(), anyhow::Error> {
    if currency.len() != 3 {
        return Err(anyhow::anyhow!(
            "Invalid currency length, must be 3 characters"
        ));
    }

    let mut encoded = [0u8; 20];
    encoded[12] = currency.as_bytes()[0];
    encoded[13] = currency.as_bytes()[1];
    encoded[14] = currency.as_bytes()[2];
    buffer.extend_from_slice(&encoded);

    Ok(())
}

fn encode_issued_amount(buffer: &mut Vec<u8>, amount: &IssuedAmount) -> Result<(), anyhow::Error> {
    let value = amount
        .value
        .parse::<f64>()
        .map_err(|e| anyhow::anyhow!("Invalid amount: {}", e))?;

    if value == 0.0 {
        buffer.extend_from_slice(&[0u8; 8]);
        return Ok(());
    }

    if value < 0.0 {
        return Err(anyhow::anyhow!("Invalid amount, must be positive"));
    }

    let abs_value = value.abs();

    let exponent = abs_value.log10().floor() as i32;
    let mantisse = abs_value / 10.0_f64.powi(exponent);
    let scale = mantisse * 1e15;
    let scale_mantisse = scale as u64;

    let mut encoded = 0u64;
    encoded |= 1u64 << 63;
    encoded |= 1u64 << 62;

    encoded |= ((exponent + 97) as u64) << 54;
    encoded |= scale_mantisse & 0x3FFFFFFFFFFFFF;

    buffer.extend_from_slice(&encoded.to_be_bytes());

    encode_currency(buffer, &amount.currency)?;

    if let Ok(issuer_address) = decode_account_address(&amount.issuer_address) {
        buffer.extend_from_slice(&issuer_address);
    } else {
        return Err(anyhow::anyhow!("Invalid issuer address"));
    }

    Ok(())
}

pub fn encode_account(
    buffer: &mut Vec<u8>,
    account: &XRPLField,
    address: &str,
) -> Result<(), anyhow::Error> {
    encode_field_header(buffer, account)?;
    buffer.extend_from_slice(&[0x14]);

    if let Ok(account_address) = decode_account_address(address) {
        buffer.extend_from_slice(&account_address);
    } else {
        return Err(anyhow::anyhow!("Invalid account address"));
    }

    Ok(())
}

fn decode_account_address(address: &str) -> Result<[u8; 20], anyhow::Error> {
    let decoded_address = bs58::decode(address)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .with_check(None)
        .into_vec()?;
    println!("Decoded address: {:?}", decoded_address);
    if decoded_address.len() != 21 {
        return Err(anyhow::anyhow!("Invalid account address length"));
    }

    let mut account_address = [0u8; 20];
    account_address.copy_from_slice(&decoded_address[1..]);

    println!("Account address: {:x?}", account_address);

    Ok(account_address)
}

pub fn encode_trust_set(
    trust_set: &TrustSet,
    private_key: String,
) -> Result<String, anyhow::Error> {
    let mut buffer = Vec::new();
    encode_uint16(&mut buffer, &TRANSACTION_TYPE, 20)?;
    encode_uint32(&mut buffer, &FLAGS, trust_set.flags)?;
    encode_uint32(&mut buffer, &SEQUENCE, trust_set.sequence)?;
    encode_field_header(&mut buffer, &LIMIT_AMOUNT)?;
    encode_issued_amount(&mut buffer, &trust_set.limit_amount)?;
    encode_fee(&mut buffer, &FEE, trust_set.fee)?;
    encode_account(&mut buffer, &ACCOUNT, &trust_set.account)?;

    sign_tx_offline(&mut buffer, private_key)?;

    let blob = hex::encode_upper(buffer);

    Ok(blob)
}

pub fn sign_tx_offline(
    trust_buffer: &mut Vec<u8>,
    private_key: String,
) -> Result<(), anyhow::Error> {
    let signing_prefix = b"TXN\x00";
    let mut signing_data = Vec::new();
    signing_data.extend_from_slice(signing_prefix);
    signing_data.extend_from_slice(trust_buffer);

    let mut hasher = Sha512::new();
    hasher.update(signing_data);
    let hash512 = hasher.finalize();

    let mut hasher = Sha256::new();
    hasher.update(&hash512[..32]);
    let hash256 = hasher.finalize().into();
    println!("Hash256: {:x?}", hash256);

    let priv_key_bytes = match hex::decode(private_key) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Err(anyhow::anyhow!("Invalid private key: {}", e));
        }
    };

    if priv_key_bytes.len() != 32 {
        return Err(anyhow::anyhow!("Invalid private key length"));
    }

    let mut priv_key = [0u8; 32];
    priv_key.copy_from_slice(&priv_key_bytes[0..32]);
    let secp = Secp256k1::new();
    let secret_key = match SecretKey::from_byte_array(priv_key) {
        Ok(key) => key,
        Err(e) => {
            return Err(anyhow::anyhow!("Invalid private key: {}", e));
        }
    };

    let public_key = PublicKey::from_secret_key(&secp, &secret_key);
    println!("   Bytes: {:02X?}", &priv_key[..8]);

    let message = Message::from_digest(hash256);
    let signature = secp.sign_ecdsa(message, &secret_key);
    let der_signature = signature.serialize_der();
    println!("DER Signature length: {}", der_signature.len());
    println!("DER Signature bytes: {:02X?}", &der_signature[..10]);
    println!("DER Signature: {:02X?}", der_signature);

    //trust_buffer.push(0x73);
    //trust_buffer.push(0x21);
    //trust_buffer.extend_from_slice(&public_key.serialize());
    encode_VL(trust_buffer, &SIGNING_PUB_KEY, &public_key.serialize())?;

    //trust_buffer.push(0x74);
    //trust_buffer.push(der_signature.len() as u8);
    //trust_buffer.extend_from_slice(&der_signature);
    encode_VL(trust_buffer, &TXN_SIGNATURE, &der_signature)?;
    println!("Buffer: {:X?}", trust_buffer);

    Ok(())
}
