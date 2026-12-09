use anyhow::Result;
use byteorder::{BigEndian, ByteOrder};
use log::{debug, info};
use pgp::{
    composed::{key::SecretKeyParamsBuilder, KeyType},
    crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::{PacketTrait, SignatureConfig, SubpacketData},
    ser::Serialize,
    types::{CompressionAlgorithm, KeyVersion, PublicKeyTrait, SecretKeyTrait},
    Deserializable, SignedSecretKey, SubkeyParamsBuilder,
};
use rand::{CryptoRng, Rng};
use smallvec::smallvec;

use crate::ARGS;

use super::{CipherSuite, HashPattern};

/// Get the data used to calculate the fingerprint of a private key
fn build_secret_key_hashdata(secret_key: impl SecretKeyTrait) -> Vec<u8> {
    let mut hashdata = vec![0x99, 0, 0, 0x04, 0, 0, 0, 0];
    BigEndian::write_u32(
        &mut hashdata[4..8],
        secret_key.created_at().timestamp() as u32,
    );
    hashdata.push(secret_key.algorithm().into());
    secret_key.public_params().to_writer(&mut hashdata).unwrap();
    let packet_len = (hashdata.len() - 3) as u16;
    BigEndian::write_u16(&mut hashdata[1..3], packet_len);
    hashdata
}

/// Copy a self-signature config, pointing it at the (re-timestamped) signing key:
/// the creation time and issuer subpackets are derived from the key and would be stale otherwise
fn refresh_self_signature_config(
    config: &SignatureConfig,
    signing_key: &impl SecretKeyTrait,
) -> SignatureConfig {
    let mut config = config.clone();
    for subpacket in config
        .hashed_subpackets
        .iter_mut()
        .chain(config.unhashed_subpackets.iter_mut())
    {
        match &mut subpacket.data {
            SubpacketData::SignatureCreationTime(time) => *time = *signing_key.created_at(),
            SubpacketData::Issuer(key_id) => *key_id = signing_key.key_id(),
            SubpacketData::IssuerFingerprint(fingerprint) => {
                *fingerprint = signing_key.fingerprint()
            }
            _ => {}
        }
    }
    config
}

pub struct VanitySecretKey {
    pub cipher_suite: CipherSuite,
    pub secret_key: SignedSecretKey,
}

impl VanitySecretKey {
    pub fn new(cipher_suite: CipherSuite, user_id: String, mut rng: impl Rng + CryptoRng) -> Self {
        let mut secret_key_params_builder = SecretKeyParamsBuilder::default();
        secret_key_params_builder
            .preferred_symmetric_algorithms(smallvec![
                SymmetricKeyAlgorithm::AES256,
                SymmetricKeyAlgorithm::AES192,
                SymmetricKeyAlgorithm::AES128,
            ])
            .preferred_hash_algorithms(smallvec![
                HashAlgorithm::SHA2_512,
                HashAlgorithm::SHA2_384,
                HashAlgorithm::SHA2_256,
                HashAlgorithm::SHA2_224,
            ])
            .preferred_compression_algorithms(smallvec![
                CompressionAlgorithm::ZLIB,
                CompressionAlgorithm::BZip2,
                CompressionAlgorithm::ZIP,
                CompressionAlgorithm::Uncompressed,
            ])
            .can_certify(true)
            .can_sign(true)
            .primary_user_id(user_id);

        match cipher_suite {
            CipherSuite::Cv25519 | CipherSuite::Ed25519 => {
                let mut subkey_params_builder = SubkeyParamsBuilder::default();
                subkey_params_builder
                    .key_type(KeyType::ECDH(ECCCurve::Curve25519))
                    .can_encrypt(true);
                secret_key_params_builder
                    .key_type(KeyType::EdDSALegacy)
                    .subkey(subkey_params_builder.build().unwrap());
            }
            CipherSuite::EcdhP256
            | CipherSuite::EcdsaP256
            | CipherSuite::EcdhP384
            | CipherSuite::EcdsaP384
            | CipherSuite::EcdhP521
            | CipherSuite::EcdsaP521 => {
                let curve = match cipher_suite {
                    CipherSuite::EcdhP256 | CipherSuite::EcdsaP256 => ECCCurve::P256,
                    CipherSuite::EcdhP384 | CipherSuite::EcdsaP384 => ECCCurve::P384,
                    CipherSuite::EcdhP521 | CipherSuite::EcdsaP521 => ECCCurve::P521,
                    _ => unreachable!(),
                };
                let mut subkey_params_builder = SubkeyParamsBuilder::default();
                subkey_params_builder
                    .key_type(KeyType::ECDH(curve.clone()))
                    .can_encrypt(true);
                secret_key_params_builder
                    .key_type(KeyType::ECDSA(curve.clone()))
                    .subkey(subkey_params_builder.build().unwrap());
            }
            CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096 => {
                let bits = match cipher_suite {
                    CipherSuite::RSA2048 => 2048,
                    CipherSuite::RSA3072 => 3072,
                    CipherSuite::RSA4096 => 4096,
                    _ => unreachable!(),
                };
                secret_key_params_builder
                    .key_type(KeyType::Rsa(bits))
                    .can_encrypt(true);
            }
        }

        let secret_key_params = secret_key_params_builder.build().unwrap();
        let secret_key = secret_key_params
            .generate(&mut rng)
            .unwrap()
            .sign(&mut rng, String::new)
            .unwrap();
        assert_eq!(secret_key.version(), KeyVersion::V4);

        Self {
            cipher_suite,
            secret_key,
        }
    }

    pub fn edit_timestamp(&mut self, timestamp: u32) {
        // RFC 9580 - OpenPGP
        // 4. Packet Syntax
        // https://datatracker.ietf.org/doc/html/rfc9580#name-packet-syntax
        let mut secret_key_bytes = self.secret_key.to_bytes().unwrap();
        let mut packet_read_pos: usize = 0;
        while packet_read_pos < secret_key_bytes.len() {
            let cipher_type_byte = secret_key_bytes[packet_read_pos];
            debug!("cipher_type_byte = {:#04X}", cipher_type_byte);
            packet_read_pos += 1;
            let (size, size_length) = match cipher_type_byte >> 6 {
                0b10 => match cipher_type_byte & 0b00000011 {
                    0 => (secret_key_bytes[packet_read_pos] as usize, 1),
                    1 => (
                        BigEndian::read_u16(&secret_key_bytes[packet_read_pos..packet_read_pos + 2])
                            as usize,
                        2,
                    ),
                    2 => (
                        BigEndian::read_u32(&secret_key_bytes[packet_read_pos..packet_read_pos + 4])
                            as usize,
                        4,
                    ),
                    3 => unimplemented!("Indeterminate length"),
                    _ => unreachable!(),
                },
                0b11 => match secret_key_bytes[packet_read_pos] {
                    x if x < 192 => (secret_key_bytes[packet_read_pos] as usize, 1),
                    x if x < 224 => (
                        (((secret_key_bytes[packet_read_pos] - 192) as usize) << 8)
                            + (secret_key_bytes[packet_read_pos + 1] as usize)
                            + 192,
                        2,
                    ),
                    255 => (
                        BigEndian::read_u32(
                            &secret_key_bytes[packet_read_pos + 1..packet_read_pos + 5],
                        ) as usize,
                        5,
                    ),
                    _ => unimplemented!("Partial body length"),
                },
                _ => unreachable!(),
            };
            debug!("size = {size}, size_length = {size_length}");
            packet_read_pos += size_length;
            let packet_type = match cipher_type_byte >> 6 {
                0b10 => (cipher_type_byte & 0b00111100) >> 2,
                0b11 => cipher_type_byte & 0b00111111,
                _ => unreachable!(),
            };
            debug!("packet_type = {packet_type:#04X}");
            // 0x05 => Secret-Key Packet
            // 0x07 => Secret-Subkey Packet
            if [0x05, 0x07].contains(&packet_type) {
                BigEndian::write_u32(
                    &mut secret_key_bytes[packet_read_pos + 1..packet_read_pos + 5],
                    timestamp,
                );
            }
            packet_read_pos += size;
        }

        // The self-signatures of this key are invalid because only the timestamp is modified
        let mut edited_key = SignedSecretKey::from_bytes(&secret_key_bytes[..]).unwrap();

        // Re-sign with the signature creation time equal to the key creation time,
        // since GnuPG rejects signatures that are older than the key they bind.
        let primary_key = &edited_key.primary_key;
        for user in &mut edited_key.details.users {
            for sig in &mut user.signatures {
                *sig = refresh_self_signature_config(&sig.config, primary_key)
                    .sign_certification(primary_key, String::new, user.id.tag(), &user.id)
                    .unwrap();
            }
        }
        for subkey in &mut edited_key.secret_subkeys {
            for sig in &mut subkey.signatures {
                *sig = refresh_self_signature_config(&sig.config, primary_key)
                    .sign_key_binding(primary_key, String::new, &subkey.key)
                    .unwrap();
            }
        }
        self.secret_key = edited_key;
    }

    pub fn hashdata(&self) -> Vec<u8> {
        match self.cipher_suite {
            CipherSuite::Ed25519
            | CipherSuite::EcdsaP256
            | CipherSuite::EcdsaP384
            | CipherSuite::EcdsaP521
            | CipherSuite::RSA2048
            | CipherSuite::RSA3072
            | CipherSuite::RSA4096 => build_secret_key_hashdata(&self.secret_key),
            CipherSuite::Cv25519
            | CipherSuite::EcdhP256
            | CipherSuite::EcdhP384
            | CipherSuite::EcdhP521 => {
                build_secret_key_hashdata(&self.secret_key.secret_subkeys[0])
            }
        }
    }

    pub fn to_armored_string(&self) -> Result<String> {
        Ok(self
            .secret_key
            .to_armored_string(pgp::ArmorOptions::default())?)
    }

    /// Whether the fingerprint of the key or any subkey matches any of the patterns
    pub fn check_pattern(&self, patterns: &[HashPattern]) -> bool {
        std::iter::once(self.secret_key.fingerprint())
            .chain(self.secret_key.secret_subkeys.iter().map(|k| k.fingerprint()))
            .any(|fp| patterns.iter().any(|p| p.is_match(fp.as_bytes())))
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
        info!(
            "Created at: {} ({})",
            self.secret_key
                .created_at()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            self.secret_key.created_at().timestamp(),
        );
        info!(
            "Fingerprint #0: {}",
            hex::encode_upper(self.secret_key.fingerprint().as_bytes())
        );
        for (i, subkey) in self.secret_key.secret_subkeys.iter().enumerate() {
            info!(
                "Fingerprint #{}: {}",
                i + 1,
                hex::encode_upper(subkey.fingerprint().as_bytes())
            );
        }
    }
}
