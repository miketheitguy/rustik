//! The OS/CTAP adapter supplies raw authData. Verify the assertion here on both platforms.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

pub(super) const RP: &str = "rustik.invalid";
pub(super) const MAX_AUTH: usize = 8192;
pub(super) trait Device {
    // Only public enrollment metadata belongs in the local status window.
    fn enrollment_report(&self) -> Option<&str> {
        None
    }
    fn register(
        &mut self,
        client: &[u8],
        user: &[u8; 32],
        exclude: &[Vec<u8>],
        input: &[u8; 32],
    ) -> Result<Registration>;
    fn assertion(
        &mut self,
        client: &[u8],
        credential: &Credential,
        input: &[u8; 32],
    ) -> Result<Assertion>;
}

pub(super) struct Registration {
    pub data: Vec<u8>,
    pub prf: Option<Secret>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Credential {
    pub id: Vec<u8>,
    pub public: Vec<u8>,
}
pub(super) struct Assertion {
    pub id: Vec<u8>,
    pub data: Vec<u8>,
    pub signature: Vec<u8>,
    pub prf: Secret,
}

fn client_data(action: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "type": format!("webauthn.{action}"),
        "challenge": URL_SAFE_NO_PAD.encode(random::<32>()?),
        "origin": format!("https://{RP}"),
        "crossOrigin":false
    }))?)
}

// The CTAP adapter needs the raw salt. Windows applies this transform itself.
#[cfg(any(target_os = "linux", test))]
pub(super) fn ctap_salt(input: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"WebAuthn PRF\0")
        .chain_update(input)
        .finalize()
        .into()
}

fn flags(data: &[u8], create: bool) -> Result<()> {
    ensure!(
        (37..=MAX_AUTH).contains(&data.len()) && data[..32] == Sha256::digest(RP)[..],
        "Wrong FIDO relying party or malformed response"
    );
    // Only ED is optional. Require UP, UV, no backup eligibility/state, AT only on creation.
    ensure!(
        data[32] & 0x7f == if create { 0x45 } else { 5 },
        "Expected verified, present, device-bound FIDO2 credential"
    );
    Ok(())
}

fn decode(data: &mut &[u8]) -> Result<Value> {
    ciborium::de::from_reader_with_recursion_limit(data, 6)
        .map_err(|_| anyhow::anyhow!("Invalid FIDO CBOR"))
}

fn extensions(mut tail: &[u8], flags: u8) -> Result<()> {
    if flags & 128 != 0 {
        ensure!(
            matches!(decode(&mut tail)?, Value::Map(_)),
            "Invalid FIDO extensions"
        );
    }
    ensure!(tail.is_empty(), "Unexpected FIDO data");
    Ok(())
}

impl Credential {
    fn parse(data: &[u8]) -> Result<Self> {
        flags(data, true)?;
        ensure!(data.len() >= 55, "Short credential");
        let n = u16::from_be_bytes([data[53], data[54]]) as usize;
        ensure!(
            (1..=1023).contains(&n) && data.len() > 55 + n,
            "Invalid credential length"
        );
        let mut tail = &data[55 + n..];
        let Value::Map(fields) = decode(&mut tail)? else {
            bail!("Invalid COSE key")
        };
        ensure!(fields.len() == 5, "Expected ES256 COSE key");
        let field = |id: i32| {
            fields
                .iter()
                .find(|(k, _)| *k == Value::from(id))
                .map(|(_, v)| v)
                .context("Missing COSE field")
        };
        ensure!(
            field(1)? == &Value::from(2)
                && field(3)? == &Value::from(-7)
                && field(-1)? == &Value::from(1),
            "Expected ES256 on P-256"
        );
        let mut public = vec![4];
        for coord in [-2, -3] {
            let b = field(coord)?
                .as_bytes()
                .context("Invalid COSE coordinate")?;
            ensure!(b.len() == 32, "Invalid ES256 point");
            public.extend(b);
        }
        extensions(tail, data[32])?;
        let cred = Self {
            id: data[55..55 + n].to_vec(),
            public,
        };
        cred.key()?;
        Ok(cred)
    }

    pub fn create(
        token: &mut impl Device,
        exclude: &[Vec<u8>],
        input: &[u8; 32],
    ) -> Result<(Self, Secret)> {
        let registration = token.register(&client_data("create")?, &random()?, exclude, input)?;
        let cred = Self::parse(&registration.data)?;
        ensure!(!exclude.contains(&cred.id), "Duplicate credential");
        let secret = match registration.prf {
            Some(output) => checked_prf(output)?,
            None => cred
                .evaluate(token, input)
                .context("PRF assertion after registration failed")?,
        };
        Ok((cred, secret))
    }

    pub fn key(&self) -> Result<VerifyingKey> {
        ensure!(
            (1..=1023).contains(&self.id.len()) && self.public.len() == 65 && self.public[0] == 4,
            "Invalid credential"
        );
        VerifyingKey::from_sec1_bytes(&self.public)
            .map_err(|_| anyhow::anyhow!("Invalid credential public key"))
    }

    pub fn evaluate(&self, token: &mut impl Device, input: &[u8; 32]) -> Result<Secret> {
        let key = self.key()?;
        let client = client_data("get")?;
        let mut response = token.assertion(&client, self, input)?;
        ensure!(response.id == self.id, "Unexpected FIDO credential");
        flags(&response.data, false)?;
        extensions(&response.data[37..], response.data[32])?;
        response.data.extend_from_slice(&Sha256::digest(client));
        let sig = Signature::from_der(&response.signature)
            .map_err(|_| anyhow::anyhow!("Invalid assertion signature format"))?;
        key.verify(&response.data, &sig)
            .map_err(|_| anyhow::anyhow!("FIDO assertion signature mismatch"))?;
        checked_prf(response.prf)
    }
}

fn checked_prf(output: Secret) -> Result<Secret> {
    ensure!(
        output.len() == 32 && output.iter().any(|x| *x != 0),
        "Expected one nonzero 32-byte FIDO PRF result"
    );
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_malformed_authenticator_data() {
        let mut bytes = Sha256::digest(RP).to_vec();
        bytes.extend([0x45, 0, 0, 0, 0]);
        bytes.extend([0; 16]);
        bytes.extend([0, 1, 7, 0xa0]);
        for len in 0..=bytes.len() {
            assert!(Credential::parse(&bytes[..len]).is_err());
        }
        bytes[0] ^= 1;
        assert!(flags(&bytes, true).is_err());
        bytes[0] ^= 1;
        for flag in [0, 1, 5, 0x41, 0x44, 0x4d, 0x55] {
            bytes[32] = flag;
            assert!(flags(&bytes, true).is_err());
        }
        assert!(extensions(&[0xa0, 0], 0x80).is_err());
        assert!(extensions(&[0x81; 64], 0x80).is_err());
        assert!(extensions(&[0xa0], 0x80).is_ok());
        assert!(Credential::parse(&vec![0; MAX_AUTH + 1]).is_err());
    }
}
