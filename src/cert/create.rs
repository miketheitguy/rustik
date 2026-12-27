use anyhow::{Result, bail, ensure};

#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum Algorithm {
    P256,
    P384,
    P521,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    #[cfg(target_os = "linux")]
    Ed25519,
    #[cfg(windows)]
    MlDsa(u8),
}

impl Algorithm {
    fn parse(value: &str) -> Result<Self> {
        Ok(match value.to_ascii_lowercase().replace('-', "").as_str() {
            "p256" | "ecdsap256" => Self::P256,
            "p384" | "ecdsap384" => Self::P384,
            "p521" | "ecdsap521" => Self::P521,
            "rsa2048" => Self::Rsa2048,
            "rsa3072" => Self::Rsa3072,
            "rsa4096" => Self::Rsa4096,
            #[cfg(target_os = "linux")]
            "ed25519" => Self::Ed25519,
            #[cfg(windows)]
            "mldsa44" => Self::MlDsa(44),
            #[cfg(windows)]
            "mldsa65" => Self::MlDsa(65),
            #[cfg(windows)]
            "mldsa87" => Self::MlDsa(87),
            _ => bail!("Unsupported key algorithm · see /cert create"),
        })
    }
    #[cfg(target_os = "linux")]
    pub fn generate(self) -> Result<rcgen::KeyPair> {
        use rcgen::{KeyPair, RsaKeySize};
        Ok(match self {
            Self::P256 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?,
            Self::P384 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?,
            Self::P521 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P521_SHA512)?,
            Self::Ed25519 => KeyPair::generate_for(&rcgen::PKCS_ED25519)?,
            Self::Rsa2048 => KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048)?,
            Self::Rsa3072 => KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA384, RsaKeySize::_3072)?,
            Self::Rsa4096 => KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA512, RsaKeySize::_4096)?,
        })
    }
}

pub(super) struct Options {
    pub algorithm: Algorithm,
    pub subject: Vec<(u64, String)>,
    #[cfg(windows)]
    pub provider: String,
    #[cfg(windows)]
    pub exportable: bool,
}

pub(super) fn help() -> Vec<String> {
    vec![
        "/cert create yubikey alg=P-384 · or alg=ML-DSA-87 · /cert yubikey".into(),
        #[cfg(windows)]
        "/cert create <software|vbs|hello|tpm> [options] · software alone accepts exportable".into(),
        #[cfg(windows)]
        "Software prefers VBS unless exportable · vbs requires it · hello and tpm default to RSA-2048".into(),
        #[cfg(windows)]
        "Software/VBS also accept ML-DSA-44/65/87 where supported · requires TLS 1.3 and server support".into(),
        #[cfg(target_os="linux")]
        "/cert create <name> [options] · creates a private, unencrypted PEM key · also supports Ed25519".into(),
        "alg=P-256 (default for software) | P-384 | P-521 | RSA-2048 | RSA-3072 | RSA-4096".into(),
        "20 years · optional subject fields cn=\"IRC user\" o=Example ou=Chat l=City st=State c=US".into(),
    ]
}

// Quoting only groups whitespace. Attribute values never become an X.500 expression.
fn words(args: &str) -> Result<Vec<String>> {
    let mut quoted = false;
    let mut word = String::new();
    let mut fields = Vec::new();
    for c in args.chars() {
        if c == '"' {
            quoted = !quoted;
        } else if c.is_whitespace() && !quoted {
            if !word.is_empty() {
                fields.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    ensure!(!quoted, "Unclosed subject quote");
    if !word.is_empty() {
        fields.push(word);
    }
    Ok(fields)
}

impl Options {
    pub fn parse(target: &str, args: &str) -> Result<Self> {
        #[cfg(windows)]
        let provider = target.to_ascii_lowercase();
        #[cfg(windows)]
        ensure!(
            matches!(provider.as_str(), "software" | "vbs" | "hello" | "tpm"),
            "Named PEM creation is unsupported on Windows · see /cert create"
        );
        #[cfg(target_os = "linux")]
        ensure!(
            super::safe_name(target),
            "Use 1–48 ASCII letters, digits, underscores or hyphens"
        );
        let mut algorithm = None;
        #[cfg(windows)]
        let mut exportable = false;
        let mut subject = Vec::new();
        for field in words(args)? {
            #[cfg(windows)]
            if field.eq_ignore_ascii_case("exportable") {
                ensure!(
                    provider == "software" && !exportable,
                    "Only software accepts exportable, once"
                );
                exportable = true;
                continue;
            }
            let (k, v) = field.split_once('=').unwrap_or(("alg", &field));
            let (oid, max) = match k.to_ascii_lowercase().as_str() {
                "alg" | "algorithm" => {
                    ensure!(algorithm.is_none(), "Duplicate key algorithm");
                    algorithm = Some(Algorithm::parse(v)?);
                    continue;
                }
                "cn" => (3, 64),
                "c" => (6, 2),
                "l" => (7, 128),
                "st" => (8, 128),
                "o" => (10, 64),
                "ou" => (11, 64),
                _ => bail!("Unknown certificate option · see /cert create"),
            };
            ensure!(
                !v.trim().is_empty()
                    && v.chars().count() <= max
                    && !v.chars().any(char::is_control),
                "Invalid {k} subject field"
            );
            ensure!(
                oid != 6 || (v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic())),
                "Use a two-letter country code"
            );
            ensure!(
                !subject.iter().any(|(id, _)| *id == oid),
                "Duplicate {k} subject field"
            );
            subject.push((
                oid,
                if oid == 6 {
                    v.to_ascii_uppercase()
                } else {
                    v.to_owned()
                },
            ));
        }
        if !subject.iter().any(|(oid, _)| *oid == 3) {
            subject.push((3, "rustik IRC client".into()));
        }
        subject.sort_by_key(|(oid, _)| match oid {
            6 => 0,
            8 => 1,
            7 => 2,
            10 => 3,
            11 => 4,
            _ => 5,
        });
        #[cfg(windows)]
        if matches!(provider.as_str(), "hello" | "tpm") {
            ensure!(
                !matches!(algorithm, Some(Algorithm::MlDsa(_))),
                "ML-DSA requires software or vbs"
            );
            algorithm.get_or_insert(Algorithm::Rsa2048);
        }
        Ok(Self {
            algorithm: algorithm.unwrap_or(Algorithm::P256),
            subject,
            #[cfg(windows)]
            provider,
            #[cfg(windows)]
            exportable,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mutated_subjects_keep_control_characters_out_of_attributes() {
        crate::mutations::exercise("alg=P-384 cn=\"Éva A\" c=DE".as_bytes(), |data| {
            if let Ok(args) = std::str::from_utf8(data)
                && let Ok(opts) = Options::parse("software", args)
            {
                assert!(
                    opts.subject
                        .iter()
                        .all(|(_, value)| !value.contains(char::is_control))
                );
            }
        });
    }

    #[test]
    fn parses_subject_without_attribute_injection() -> Result<()> {
        let opts = Options::parse("software", r#"AlG=p-384 CN="Éva A, O=literal" C=de"#)?;
        assert_eq!(opts.algorithm, Algorithm::P384);
        assert_eq!(
            opts.subject,
            [(6, "DE".into()), (3, "Éva A, O=literal".into())]
        );
        for bad in [
            "c=USA",
            "cn=one CN=two",
            "cn=\"",
            "alg=rsa512",
            "P256 RSA2048",
            "cn=",
        ] {
            assert!(Options::parse("software", bad).is_err());
        }
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn no_protection_downgrade() -> Result<()> {
        let opts = Options::parse("VbS", "mL-dSa-87")?;
        assert_eq!(opts.provider, "vbs");
        assert_eq!(opts.algorithm, Algorithm::MlDsa(87));
        assert!(!opts.exportable);
        assert!(Options::parse("SoFtWaRe", "ExPoRtAbLe")?.exportable);
        for ksp in ["vbs", "tpm", "hello"] {
            assert!(Options::parse(ksp, "EXPORTABLE").is_err());
        }
        Ok(())
    }
}
