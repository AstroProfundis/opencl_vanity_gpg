use anyhow::{Context, Result};
use log::info;
use pgp::{
    composed::{ArmorOptions, KeyDetails, KeyType, SignedSecretKey, SignedSecretSubKey},
    crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::{
        Features, KeyFlags, PacketTrait, PublicKey, PublicSubkey, SecretKey, SecretSubkey,
        SignatureConfig, SubpacketData, UserId,
    },
    ser::Serialize,
    types::{
        CompressionAlgorithm, Fingerprint, KeyDetails as _, KeyVersion, Password, PublicParams,
        SecretParams, Timestamp,
    },
};
use rand::{CryptoRng, Rng};
use smallvec::smallvec;

use crate::ARGS;

use super::{format_timestamp, CipherSuite, HashPattern, RarityFilter};

impl CipherSuite {
    fn primary_key_type(self) -> KeyType {
        match self {
            CipherSuite::Ed25519 | CipherSuite::Cv25519 => KeyType::Ed25519Legacy,
            CipherSuite::EcdsaP256 | CipherSuite::EcdhP256 => KeyType::ECDSA(ECCCurve::P256),
            CipherSuite::EcdsaP384 | CipherSuite::EcdhP384 => KeyType::ECDSA(ECCCurve::P384),
            CipherSuite::EcdsaP521 | CipherSuite::EcdhP521 => KeyType::ECDSA(ECCCurve::P521),
            CipherSuite::RSA2048 => KeyType::Rsa(2048),
            CipherSuite::RSA3072 => KeyType::Rsa(3072),
            CipherSuite::RSA4096 => KeyType::Rsa(4096),
            CipherSuite::Ed25519Rfc9580 | CipherSuite::X25519Rfc9580 => KeyType::Ed25519,
        }
    }

    fn subkey_type(self) -> Option<KeyType> {
        match self {
            CipherSuite::Ed25519 | CipherSuite::Cv25519 => {
                Some(KeyType::ECDH(ECCCurve::Curve25519Legacy))
            }
            CipherSuite::EcdsaP256 | CipherSuite::EcdhP256 => Some(KeyType::ECDH(ECCCurve::P256)),
            CipherSuite::EcdsaP384 | CipherSuite::EcdhP384 => Some(KeyType::ECDH(ECCCurve::P384)),
            CipherSuite::EcdsaP521 | CipherSuite::EcdhP521 => Some(KeyType::ECDH(ECCCurve::P521)),
            CipherSuite::Ed25519Rfc9580 | CipherSuite::X25519Rfc9580 => Some(KeyType::X25519),
            CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096 => None,
        }
    }

    /// Whether the vanity fingerprint is searched on the encryption subkey
    fn searches_subkey(self) -> bool {
        matches!(
            self,
            CipherSuite::Cv25519
                | CipherSuite::EcdhP256
                | CipherSuite::EcdhP384
                | CipherSuite::EcdhP521
                | CipherSuite::X25519Rfc9580
        )
    }
}

/// The keypair whose fingerprint is being searched for.
///
/// Only this keypair is generated up front, since the fingerprint covers nothing else;
/// the rest of the key is built and signed once a matching creation time is found.
pub struct KeyCandidate {
    cipher_suite: CipherSuite,
    key_type: KeyType,
    public_params: PublicParams,
    secret_params: SecretParams,
}

impl KeyCandidate {
    pub fn new(cipher_suite: CipherSuite, rng: impl Rng + CryptoRng) -> Result<Self> {
        let key_type = if cipher_suite.searches_subkey() {
            cipher_suite
                .subkey_type()
                .expect("a suite searching on the subkey has one")
        } else {
            cipher_suite.primary_key_type()
        };
        let (public_params, secret_params) = key_type.generate(rng)?;
        Ok(Self {
            cipher_suite,
            key_type,
            public_params,
            secret_params,
        })
    }

    /// The data hashed into the V4 fingerprint of this keypair created at `timestamp`
    ///
    /// RFC 9580 - 5.5.4.2. Version 4 Key ID and Fingerprint
    /// https://datatracker.ietf.org/doc/html/rfc9580#name-version-4-key-id-and-finger
    /// The timestamp is the big-endian u32 at bytes 4..8, which the device rewrites.
    pub fn hashdata(&self, timestamp: u32) -> Vec<u8> {
        let mut hashdata = vec![0x99, 0, 0, 0x04];
        hashdata.extend_from_slice(&timestamp.to_be_bytes());
        hashdata.push(self.key_type.to_alg().into());
        self.public_params
            .to_writer(&mut hashdata)
            .expect("writing to a Vec cannot fail");
        let packet_len = u16::try_from(hashdata.len() - 3).expect("public key packet fits in u16");
        hashdata[1..3].copy_from_slice(&packet_len.to_be_bytes());
        hashdata
    }

    /// Build the full key around this keypair, with every key and self-signature created at `timestamp`
    pub fn finalize(
        self,
        timestamp: u32,
        user_id: &str,
        mut rng: impl Rng + CryptoRng,
    ) -> Result<VanitySecretKey> {
        let cipher_suite = self.cipher_suite;
        let created_at = Timestamp::from_secs(timestamp);
        let searched = (self.key_type, self.public_params, self.secret_params);
        let (primary, subkey) = if cipher_suite.searches_subkey() {
            let key_type = cipher_suite.primary_key_type();
            let (public_params, secret_params) = key_type.generate(&mut rng)?;
            ((key_type, public_params, secret_params), Some(searched))
        } else {
            let subkey = match cipher_suite.subkey_type() {
                Some(key_type) => {
                    let (public_params, secret_params) = key_type.generate(&mut rng)?;
                    Some((key_type, public_params, secret_params))
                }
                None => None,
            };
            (searched, subkey)
        };

        let password = Password::empty();
        let (key_type, public_params, secret_params) = primary;
        let primary_key = SecretKey::new(
            PublicKey::new(
                KeyVersion::V4,
                key_type.to_alg(),
                created_at,
                None,
                public_params,
            )?,
            secret_params,
        )?;

        let mut keyflags = KeyFlags::default();
        keyflags.set_certify(true);
        keyflags.set_sign(true);
        if subkey.is_none() {
            keyflags.set_encrypt_comms(true);
            keyflags.set_encrypt_storage(true);
        }
        let mut features = Features::default();
        features.set_seipd_v1(true);
        let details = KeyDetails::new(
            Some(UserId::from_str(Default::default(), user_id)?),
            vec![],
            vec![],
            keyflags,
            features,
            smallvec![
                SymmetricKeyAlgorithm::AES256,
                SymmetricKeyAlgorithm::AES192,
                SymmetricKeyAlgorithm::AES128,
            ],
            smallvec![
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha224,
            ],
            smallvec![
                CompressionAlgorithm::ZLIB,
                CompressionAlgorithm::BZip2,
                CompressionAlgorithm::ZIP,
                CompressionAlgorithm::Uncompressed,
            ],
            smallvec![],
        )
        .sign(&mut rng, &primary_key, primary_key.public_key(), &password)?;

        let secret_subkeys = match subkey {
            Some((key_type, public_params, secret_params)) => {
                let subkey = SecretSubkey::new(
                    PublicSubkey::new(
                        KeyVersion::V4,
                        key_type.to_alg(),
                        created_at,
                        None,
                        public_params,
                    )?,
                    secret_params,
                )?;
                let mut keyflags = KeyFlags::default();
                keyflags.set_encrypt_comms(true);
                keyflags.set_encrypt_storage(true);
                let signature = subkey.sign(
                    &mut rng,
                    &primary_key,
                    primary_key.public_key(),
                    &password,
                    keyflags,
                    None,
                )?;
                vec![SignedSecretSubKey::new(subkey, vec![signature])]
            }
            None => vec![],
        };

        let mut secret_key = SignedSecretKey::new(primary_key, details, vec![], secret_subkeys);
        backdate_self_signatures(&mut secret_key, created_at, &password)?;

        Ok(VanitySecretKey { secret_key })
    }
}

/// Re-sign every self-signature with its creation time set to `created_at`.
///
/// The library stamps self-signatures with the current time, which GnuPG rejects
/// when it is earlier than the key creation time, as with future timestamps.
/// Only the creation time is replaced, so the subpackets stay as the library chose them.
fn backdate_self_signatures(
    key: &mut SignedSecretKey,
    created_at: Timestamp,
    password: &Password,
) -> Result<()> {
    let backdated_config = |signature: &pgp::packet::Signature| -> Result<SignatureConfig> {
        let mut config = signature
            .config()
            .context("self-signature has no known config")?
            .clone();
        for subpacket in &mut config.hashed_subpackets {
            if let SubpacketData::SignatureCreationTime(time) = &mut subpacket.data {
                *time = created_at;
            }
        }
        Ok(config)
    };

    let primary_key = &key.primary_key;
    for user in &mut key.details.users {
        for signature in &mut user.signatures {
            *signature = backdated_config(signature)?.sign_certification(
                primary_key,
                primary_key.public_key(),
                password,
                user.id.tag(),
                &user.id,
            )?;
        }
    }
    for subkey in &mut key.secret_subkeys {
        for signature in &mut subkey.signatures {
            *signature = backdated_config(signature)?.sign_subkey_binding(
                primary_key,
                primary_key.public_key(),
                password,
                subkey.key.public_key(),
            )?;
        }
    }
    Ok(())
}

pub struct VanitySecretKey {
    pub secret_key: SignedSecretKey,
}

impl VanitySecretKey {
    pub fn to_armored_string(&self) -> Result<String> {
        Ok(self.secret_key.to_armored_string(ArmorOptions::default())?)
    }

    /// Fingerprints of the key and its subkeys
    pub fn fingerprints(&self) -> impl Iterator<Item = Fingerprint> + '_ {
        std::iter::once(self.secret_key.primary_key.fingerprint()).chain(
            self.secret_key
                .secret_subkeys
                .iter()
                .map(|k| k.key.fingerprint()),
        )
    }

    /// Whether the fingerprint of the key or any subkey matches any of the patterns
    pub fn check_pattern(&self, patterns: &[HashPattern]) -> bool {
        self.fingerprints()
            .any(|fp| patterns.iter().any(|p| p.is_match(fp.as_bytes())))
    }

    /// Whether the fingerprint of the key or any subkey is rare enough
    pub fn check_rarity(&self, rarity: &RarityFilter) -> bool {
        self.fingerprints().any(|fp| rarity.is_match(fp.as_bytes()))
    }

    pub fn log_state(&self) {
        if ARGS.no_secret_key_logging {
            info!("Get a vanity key!");
        } else {
            info!(
                "Get a vanity key: \n{}",
                self.to_armored_string().unwrap_or_default()
            );
        }
        let created_at = self.secret_key.primary_key.created_at().as_secs();
        info!(
            "Created at: {} ({})",
            format_timestamp(created_at.into()),
            created_at,
        );
        info!(
            "Fingerprint #0: {}",
            hex::encode_upper(self.secret_key.primary_key.fingerprint().as_bytes())
        );
        for (i, subkey) in self.secret_key.secret_subkeys.iter().enumerate() {
            info!(
                "Fingerprint #{}: {}",
                i + 1,
                hex::encode_upper(subkey.key.fingerprint().as_bytes())
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::Deserializable;
    use sha1::{Digest, Sha1};

    fn assert_finalized_key_matches_hashdata(cipher_suite: CipherSuite) {
        let mut rng = rand::thread_rng();
        let timestamp = 1_700_000_000;
        let candidate = KeyCandidate::new(cipher_suite, &mut rng).unwrap();
        let expected_fingerprint = Sha1::digest(candidate.hashdata(timestamp)).to_vec();

        let key = candidate
            .finalize(timestamp, "Test <test@example.com>", &mut rng)
            .unwrap();

        let searched_fingerprint = match cipher_suite.searches_subkey() {
            true => key.secret_key.secret_subkeys[0].key.fingerprint(),
            false => key.secret_key.primary_key.fingerprint(),
        };
        assert_eq!(searched_fingerprint.as_bytes(), expected_fingerprint);
        assert_eq!(key.secret_key.primary_key.created_at().as_secs(), timestamp);
        for subkey in &key.secret_key.secret_subkeys {
            assert_eq!(subkey.key.created_at().as_secs(), timestamp);
        }
        let signatures = key
            .secret_key
            .details
            .users
            .iter()
            .flat_map(|u| &u.signatures)
            .chain(
                key.secret_key
                    .secret_subkeys
                    .iter()
                    .flat_map(|k| &k.signatures),
            );
        for signature in signatures {
            assert_eq!(signature.created().map(Timestamp::as_secs), Some(timestamp));
        }
        key.secret_key.verify_bindings().unwrap();

        // The armored output must parse back to the same, still valid key
        let (parsed, _) = SignedSecretKey::from_string(&key.to_armored_string().unwrap()).unwrap();
        parsed.verify_bindings().unwrap();
        assert_eq!(parsed, key.secret_key);
    }

    #[test]
    fn primary_key_fingerprint_matches_hashdata() {
        assert_finalized_key_matches_hashdata(CipherSuite::Ed25519);
        assert_finalized_key_matches_hashdata(CipherSuite::EcdsaP256);
        assert_finalized_key_matches_hashdata(CipherSuite::Ed25519Rfc9580);
    }

    #[test]
    fn subkey_fingerprint_matches_hashdata() {
        assert_finalized_key_matches_hashdata(CipherSuite::Cv25519);
        assert_finalized_key_matches_hashdata(CipherSuite::EcdhP384);
        assert_finalized_key_matches_hashdata(CipherSuite::X25519Rfc9580);
    }
}
