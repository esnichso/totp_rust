use data_encoding::BASE32;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

type HmacSha1 = Hmac<Sha1>;

fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha1::new_from_slice(key).expect("hmac takes all key lenghts");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn base32_decode(base32: &str) -> Vec<u8> {
    BASE32.decode(base32.as_bytes()).expect("invalid base32")
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .expect("system time smaller then unix epoch")
        .as_secs()
}

fn current_unix_secs() -> u64 {
    let now = SystemTime::now();
    unix_secs(now)
}

fn dynamic_truncate(payload: &[u8]) -> u32 {
    let offset = {
        let last = payload.last().expect("SHA-1 ensures 20 bytes");
        *last & 0x0f
    } as usize;

    let chunk = &payload[offset..offset + 4];

    u32::from_be_bytes(chunk.try_into().expect("chunk must be 4 bytes")) & 0x7fff_ffff
}

fn totp(secret: &str, unix_secs: u64, digits: u32, timer: u64) -> u32 {
    let secret_bytes = base32_decode(secret);
    let counter: u64 = unix_secs / timer;
    let counter_bytes = counter.to_be_bytes();
    let hash = hmac_sha1(&secret_bytes, &counter_bytes);
    let value = dynamic_truncate(&hash);
    value % 10u32.pow(digits)
}

fn normalize_base32_secret(input: &str) -> String {
    let mut sanitized = input.to_ascii_uppercase();
    sanitized.retain(|c| !c.is_ascii_whitespace() && c != '-');
    sanitized.trim_end_matches("=").to_owned()
}

fn main() {
    let secret = {
        println!("Please enter your secret:");
        let mut input = String::new();
        io::stdin()
            .read_line(&mut input)
            .expect("failed to read secret");
        input.trim().to_owned()
    }; // GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ

    let secret = normalize_base32_secret(&secret);

    let digits = totp(&secret, current_unix_secs(), 6, 30);

    println!("{digits}");
}
