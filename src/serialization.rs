use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::errors::Result;

#[cfg(not(feature = "sonic-rs"))]
pub(crate) use serde_json::{Error as JsonError, from_slice, to_string, to_vec};
#[cfg(feature = "sonic-rs")]
pub(crate) use sonic_rs::{Error as JsonError, to_string, to_vec};

#[cfg(feature = "sonic-rs")]
pub(crate) fn from_slice<'a, T: Deserialize<'a>>(
    input: &'a [u8],
) -> std::result::Result<T, JsonError> {
    // Validate bytes before any deserializer can borrow string content.
    let input = std::str::from_utf8(input).map_err(<JsonError as serde::de::Error>::custom)?;
    sonic_rs::from_str(input)
}

#[inline]
pub(crate) fn b64_encode<T: AsRef<[u8]>>(input: T) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

#[inline]
pub(crate) fn b64_decode<T: AsRef<[u8]>>(input: T) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(input).map_err(|e| e.into())
}

/// Serializes a struct to JSON and encodes it in base64
pub(crate) fn b64_encode_part<T: Serialize>(input: &T) -> Result<String> {
    let json = to_vec(input)?;
    Ok(b64_encode(json))
}

/// This is used to decode from base64 then deserialize from JSON to several structs:
/// - The user-provided struct
/// - The ClaimsForValidation struct from this crate to run validation on
pub(crate) struct DecodedJwtPartClaims {
    b64_decoded: Vec<u8>,
}

impl DecodedJwtPartClaims {
    pub fn from_jwt_part_claims(encoded_jwt_part_claims: impl AsRef<[u8]>) -> Result<Self> {
        Ok(Self { b64_decoded: b64_decode(encoded_jwt_part_claims)? })
    }

    pub fn deserialize<'a, T: Deserialize<'a>>(&'a self) -> Result<T> {
        Ok(from_slice(&self.b64_decoded)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_utf8_claims() {
        let claims = DecodedJwtPartClaims { b64_decoded: b"\"\xff\"".to_vec() };
        assert!(claims.deserialize::<String>().is_err());
    }
}
