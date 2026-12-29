//! 3-Flight Mutual Hybrid-PQ POP-to-POP Cloud VLAN Trunk Handshake & Transport Session.
//!
//! When devices in `#my-home`'s Cloud VLAN connect to **different VPN POPs** (for example, the home
//! router on POP Chicago via IPsec and a phone on POP Tokyo via WireGuard), the two VPN POP server
//! plugins establish a mutually authenticated post-quantum trunk for `#my-home`:
//! - Forward-secret key agreement combining `X448 + ML-KEM-1024` encapsulation with fresh
//!   ephemeral-ephemeral `X448` Diffie-Hellman.
//! - Mutual POP authentication: both POPs verify each other's `OperationalDelegation` back to
//!   `#my-home`'s `VlanId` (`Ed448 + SLH-DSA-SHAKE-256f`) and verify `Ed448 + ML-DSA-87` transcript signatures.
//! - Directional `XChaCha20-Poly1305` Cloud VLAN packet encryption with a 64-packet sliding anti-replay window.

use cx448::x448::{PublicKey as X448PublicKey, StaticSecret as X448StaticSecret};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    cbor::{from_cbor_bytes, to_canonical_cbor},
    crypto::{
        HybridKemCiphertext, HybridKemPublicKey, HybridOpSignature,
        aead::{open, seal, seal_random_nonce},
        hash::{csprng_fill, domain_hash, keyed_prf, random_array},
    },
    error::{H2cError, Result},
    identity::{OperationalDelegation, PopOperationalIdentity},
    naming::VlanId,
};

/// Protocol version for the POP-to-POP Cloud VLAN trunk handshake.
pub const TRUNK_PROTOCOL_VERSION: u8 = 1;

const RESP_POP_SIGN_CTX: &[u8] = b"H2C-v1-TRUNK-RESP-POP";
const INIT_POP_SIGN_CTX: &[u8] = b"H2C-v1-TRUNK-INIT-POP";

/// Flight 1 (`Initiator POP -> Responder POP`): opens hybrid-PQ + ephemeral X448 trunk for `vlan_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkInit {
    pub version: u8,
    pub vlan_id: VlanId,
    pub initiator_pop_id: String,
    pub initiator_nonce: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub initiator_ephemeral_x448_pk: Vec<u8>,
    pub kem_ciphertext: HybridKemCiphertext,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PopAuthPayload {
    delegation: OperationalDelegation,
    pop_signature: HybridOpSignature,
}

/// Flight 2 (`Responder POP -> Initiator POP`): completes DH/KEM and authenticates Responder POP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkResponse {
    pub responder_nonce: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub responder_ephemeral_x448_pk: Vec<u8>,
    pub auth_nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub encrypted_auth: Vec<u8>,
}

/// Flight 3 (`Initiator POP -> Responder POP`): authenticates Initiator POP under encrypted handshake key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrunkFinish {
    pub auth_nonce: [u8; 24],
    #[serde(with = "serde_bytes")]
    pub encrypted_auth: Vec<u8>,
}

/// Ephemeral state held by the Initiator POP between [`TrunkInit`] and [`TrunkResponse`].
pub struct TrunkInitiatorState {
    vlan_id: VlanId,
    expected_responder_pop_id: String,
    expected_responder_kem_pk: HybridKemPublicKey,
    init_bytes: Vec<u8>,
    initiator_nonce: [u8; 32],
    initiator_eph_sk: X448StaticSecret,
    kem_ss: [u8; 32],
}

impl Drop for TrunkInitiatorState {
    fn drop(&mut self) {
        self.kem_ss.zeroize();
    }
}

/// Ephemeral state held by the Responder POP between [`TrunkResponse`] and [`TrunkFinish`].
pub struct TrunkResponderState {
    vlan_id: VlanId,
    expected_initiator_pop_id: String,
    hs_secret: [u8; 32],
    th2: [u8; 32],
    encrypted_resp_auth: Vec<u8>,
}

impl Drop for TrunkResponderState {
    fn drop(&mut self) {
        self.hs_secret.zeroize();
    }
}

impl TrunkInitiatorState {
    /// Initiate a POP-to-POP Cloud VLAN trunk toward `responder_pop_id` using `responder_kem_pk` (from SRA).
    pub fn initiate(
        vlan_id: VlanId,
        initiator_pop: &PopOperationalIdentity,
        responder_pop_id: impl Into<String>,
        responder_kem_pk: &HybridKemPublicKey,
    ) -> Result<(Self, TrunkInit)> {
        let (kem_ss_obj, kem_ciphertext) = responder_kem_pk.encapsulate()?;
        let mut kem_ss = *kem_ss_obj.as_bytes();

        let mut eph_seed = [0u8; 56];
        csprng_fill(&mut eph_seed)?;
        let initiator_eph_sk = X448StaticSecret::from(eph_seed);
        eph_seed.zeroize();
        let initiator_eph_pk = X448PublicKey::from(&initiator_eph_sk);

        let initiator_nonce = random_array::<32>()?;

        let init = TrunkInit {
            version: TRUNK_PROTOCOL_VERSION,
            vlan_id,
            initiator_pop_id: initiator_pop.pop_id().to_string(),
            initiator_nonce,
            initiator_ephemeral_x448_pk: initiator_eph_pk.to_bytes().to_vec(),
            kem_ciphertext,
        };
        let init_bytes = match to_canonical_cbor(&init) {
            Ok(b) => b,
            Err(e) => {
                kem_ss.zeroize();
                return Err(e);
            }
        };

        Ok((
            Self {
                vlan_id,
                expected_responder_pop_id: responder_pop_id.into(),
                expected_responder_kem_pk: responder_kem_pk.clone(),
                init_bytes,
                initiator_nonce,
                initiator_eph_sk,
                kem_ss,
            },
            init,
        ))
    }

    /// Verify [`TrunkResponse`], authenticate Initiator POP with `initiator_delegation`, and derive [`TransportSession`].
    pub fn complete(
        self,
        response: &TrunkResponse,
        initiator_pop: &PopOperationalIdentity,
        initiator_delegation: &OperationalDelegation,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<(TrunkFinish, TransportSession)> {
        initiator_delegation.verify(Some(&self.vlan_id), min_epoch, now_unix)?;
        if initiator_pop.pop_id() != initiator_delegation.payload.pop_id
            || initiator_pop.signing_public_key() != &initiator_delegation.payload.pop_signing_pk
        {
            return Err(H2cError::KeyBindingMismatch(
                "initiator POP identity does not match OperationalDelegation",
            ));
        }

        let resp_eph_pk = X448PublicKey::from_bytes(&response.responder_ephemeral_x448_pk)
            .ok_or(H2cError::NonContributoryKeyExchange)?;
        let eph_dh = self.initiator_eph_sk.diffie_hellman(&resp_eph_pk);
        if !eph_dh.was_contributory() {
            return Err(H2cError::NonContributoryKeyExchange);
        }
        let mut eph_dh_bytes = eph_dh.to_bytes();

        let mut hs_secret = derive_trunk_secret(
            &self.kem_ss,
            &eph_dh_bytes,
            &self.initiator_nonce,
            &response.responder_nonce,
            &self.vlan_id,
        );
        eph_dh_bytes.zeroize();

        let th2 = domain_hash(
            "H2C-v1-TRUNK-TH2",
            &[
                &self.init_bytes,
                &response.responder_nonce,
                &response.responder_ephemeral_x448_pk,
            ],
        );

        let mut r2i_hs_key = keyed_prf(&hs_secret, "H2C-v1-TRUNK-R2I-KEY", &[&th2]);
        let resp_auth_res = open(
            &r2i_hs_key,
            &response.auth_nonce,
            &th2,
            &response.encrypted_auth,
        );
        r2i_hs_key.zeroize();
        let resp_auth_bytes = match resp_auth_res {
            Ok(b) => b,
            Err(e) => {
                hs_secret.zeroize();
                return Err(e);
            }
        };

        let resp_auth: PopAuthPayload = from_cbor_bytes(&resp_auth_bytes)?;
        resp_auth
            .delegation
            .verify(Some(&self.vlan_id), min_epoch, now_unix)?;

        if resp_auth.delegation.payload.pop_id != self.expected_responder_pop_id {
            hs_secret.zeroize();
            return Err(H2cError::KeyBindingMismatch(
                "responder POP ID mismatch against expected route announcement POP",
            ));
        }
        if resp_auth.delegation.payload.pop_kem_pk != self.expected_responder_kem_pk {
            hs_secret.zeroize();
            return Err(H2cError::KeyBindingMismatch(
                "responder POP KEM key mismatch against encapsulated SRA key",
            ));
        }

        resp_auth.delegation.payload.pop_signing_pk.verify(
            RESP_POP_SIGN_CTX,
            &th2,
            &resp_auth.pop_signature,
        )?;

        let init_del_cbor = to_canonical_cbor(initiator_delegation)?;
        let th3 = domain_hash(
            "H2C-v1-TRUNK-TH3",
            &[&th2, &response.encrypted_auth, &init_del_cbor],
        );
        let pop_signature = initiator_pop
            .signing_keypair()
            .sign(INIT_POP_SIGN_CTX, &th3)?;

        let init_auth_cbor = to_canonical_cbor(&PopAuthPayload {
            delegation: initiator_delegation.clone(),
            pop_signature,
        })?;

        let mut i2r_hs_key = keyed_prf(&hs_secret, "H2C-v1-TRUNK-I2R-KEY", &[&th2]);
        let (auth_nonce, encrypted_auth) = seal_random_nonce(&i2r_hs_key, &th2, &init_auth_cbor)?;
        i2r_hs_key.zeroize();

        let final_th = domain_hash("H2C-v1-TRUNK-FINAL", &[&th3, &encrypted_auth]);
        let session = TransportSession::derive_from_handshake(
            &hs_secret,
            &final_th,
            self.vlan_id,
            self.expected_responder_pop_id.clone(),
            TrunkRole::Initiator,
        );
        hs_secret.zeroize();

        Ok((
            TrunkFinish {
                auth_nonce,
                encrypted_auth,
            },
            session,
        ))
    }
}

impl TrunkResponderState {
    /// Respond to an inbound [`TrunkInit`] on a VPN Server POP.
    pub fn respond(
        init: &TrunkInit,
        responder_pop: &PopOperationalIdentity,
        responder_delegation: &OperationalDelegation,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<(Self, TrunkResponse)> {
        if init.version != TRUNK_PROTOCOL_VERSION {
            return Err(H2cError::HandshakeError("unsupported TrunkInit version"));
        }
        responder_delegation.verify(Some(&init.vlan_id), min_epoch, now_unix)?;
        if responder_pop.pop_id() != responder_delegation.payload.pop_id
            || responder_pop.signing_public_key() != &responder_delegation.payload.pop_signing_pk
            || responder_pop.kem_public_key() != &responder_delegation.payload.pop_kem_pk
        {
            return Err(H2cError::KeyBindingMismatch(
                "responder POP operational keys do not match OperationalDelegation",
            ));
        }

        let init_eph_pk = X448PublicKey::from_bytes(&init.initiator_ephemeral_x448_pk)
            .ok_or(H2cError::NonContributoryKeyExchange)?;
        let kem_ss = responder_pop
            .kem_keypair()
            .decapsulate(&init.kem_ciphertext)?;

        let mut resp_eph_seed = [0u8; 56];
        csprng_fill(&mut resp_eph_seed)?;
        let resp_eph_sk = X448StaticSecret::from(resp_eph_seed);
        resp_eph_seed.zeroize();
        let resp_eph_pk = X448PublicKey::from(&resp_eph_sk);
        let eph_dh = resp_eph_sk.diffie_hellman(&init_eph_pk);
        drop(resp_eph_sk);
        if !eph_dh.was_contributory() {
            return Err(H2cError::NonContributoryKeyExchange);
        }
        let mut eph_dh_bytes = eph_dh.to_bytes();

        let responder_nonce = random_array::<32>()?;
        let hs_secret = derive_trunk_secret(
            kem_ss.as_bytes(),
            &eph_dh_bytes,
            &init.initiator_nonce,
            &responder_nonce,
            &init.vlan_id,
        );
        eph_dh_bytes.zeroize();

        let init_bytes = to_canonical_cbor(init)?;
        let resp_eph_pk_bytes = resp_eph_pk.to_bytes().to_vec();
        let th2 = domain_hash(
            "H2C-v1-TRUNK-TH2",
            &[&init_bytes, &responder_nonce, &resp_eph_pk_bytes],
        );

        let pop_signature = responder_pop
            .signing_keypair()
            .sign(RESP_POP_SIGN_CTX, &th2)?;
        let resp_auth_cbor = to_canonical_cbor(&PopAuthPayload {
            delegation: responder_delegation.clone(),
            pop_signature,
        })?;

        let mut r2i_hs_key = keyed_prf(&hs_secret, "H2C-v1-TRUNK-R2I-KEY", &[&th2]);
        let (auth_nonce, encrypted_auth) = seal_random_nonce(&r2i_hs_key, &th2, &resp_auth_cbor)?;
        r2i_hs_key.zeroize();

        let state = Self {
            vlan_id: init.vlan_id,
            expected_initiator_pop_id: init.initiator_pop_id.clone(),
            hs_secret,
            th2,
            encrypted_resp_auth: encrypted_auth.clone(),
        };

        Ok((
            state,
            TrunkResponse {
                responder_nonce,
                responder_ephemeral_x448_pk: resp_eph_pk_bytes,
                auth_nonce,
                encrypted_auth,
            },
        ))
    }

    /// Verify [`TrunkFinish`] from the Initiator POP and establish the Responder POP's [`TransportSession`].
    pub fn finalize(
        self,
        finish: &TrunkFinish,
        min_epoch: u64,
        now_unix: u64,
    ) -> Result<TransportSession> {
        let mut i2r_hs_key = keyed_prf(&self.hs_secret, "H2C-v1-TRUNK-I2R-KEY", &[&self.th2]);
        let init_auth_res = open(
            &i2r_hs_key,
            &finish.auth_nonce,
            &self.th2,
            &finish.encrypted_auth,
        );
        i2r_hs_key.zeroize();
        let init_auth_bytes = init_auth_res?;

        let init_auth: PopAuthPayload = from_cbor_bytes(&init_auth_bytes)?;
        init_auth
            .delegation
            .verify(Some(&self.vlan_id), min_epoch, now_unix)?;
        if init_auth.delegation.payload.pop_id != self.expected_initiator_pop_id {
            return Err(H2cError::KeyBindingMismatch(
                "initiator POP ID mismatch in TrunkFinish",
            ));
        }

        let init_del_cbor = to_canonical_cbor(&init_auth.delegation)?;
        let th3 = domain_hash(
            "H2C-v1-TRUNK-TH3",
            &[&self.th2, &self.encrypted_resp_auth, &init_del_cbor],
        );
        init_auth.delegation.payload.pop_signing_pk.verify(
            INIT_POP_SIGN_CTX,
            &th3,
            &init_auth.pop_signature,
        )?;

        let final_th = domain_hash("H2C-v1-TRUNK-FINAL", &[&th3, &finish.encrypted_auth]);
        Ok(TransportSession::derive_from_handshake(
            &self.hs_secret,
            &final_th,
            self.vlan_id,
            self.expected_initiator_pop_id.clone(),
            TrunkRole::Responder,
        ))
    }
}

fn derive_trunk_secret(
    kem_ss: &[u8; 32],
    eph_dh_ss: &[u8; 56],
    init_nonce: &[u8; 32],
    resp_nonce: &[u8; 32],
    vlan_id: &VlanId,
) -> [u8; 32] {
    domain_hash(
        "H2C-v1-TRUNK-MASTER-SECRET",
        &[
            kem_ss,
            eph_dh_ss,
            init_nonce,
            resp_nonce,
            vlan_id.as_bytes(),
        ],
    )
}

/// POP role in an inter-POP Cloud VLAN trunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrunkRole {
    Initiator,
    Responder,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DirectionalKeys {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce_prefix: [u8; 16],
    rx_nonce_prefix: [u8; 16],
}

/// Encrypted Cloud VLAN IP packet carried across an inter-POP hybrid-PQ trunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedTransportFrame {
    pub session_id: [u8; 16],
    pub vlan_id: VlanId,
    pub counter: u64,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Established post-quantum POP-to-POP Cloud VLAN trunk session (`XChaCha20-Poly1305` + 64-pkt replay window).
pub struct TransportSession {
    session_id: [u8; 16],
    vlan_id: VlanId,
    remote_pop_id: String,
    role: TrunkRole,
    keys: DirectionalKeys,
    tx_counter: u64,
    replay_max_seq: Option<u64>,
    replay_bitmap: u64,
}

impl TransportSession {
    fn derive_from_handshake(
        hs_secret: &[u8; 32],
        final_th: &[u8; 32],
        vlan_id: VlanId,
        remote_pop_id: String,
        role: TrunkRole,
    ) -> Self {
        let session_hash = keyed_prf(hs_secret, "H2C-v1-TRUNK-SESSION-ID", &[final_th]);
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&session_hash[0..16]);

        let i2r_key = keyed_prf(hs_secret, "H2C-v1-TRUNK-I2R-DATA", &[final_th]);
        let r2i_key = keyed_prf(hs_secret, "H2C-v1-TRUNK-R2I-DATA", &[final_th]);
        let nonce_material = keyed_prf(hs_secret, "H2C-v1-TRUNK-NONCE-PREFIX", &[final_th]);
        let mut i2r_prefix = [0u8; 16];
        let mut r2i_prefix = [0u8; 16];
        i2r_prefix.copy_from_slice(&nonce_material[0..16]);
        r2i_prefix.copy_from_slice(&nonce_material[16..32]);

        let keys = match role {
            TrunkRole::Initiator => DirectionalKeys {
                tx_key: i2r_key,
                rx_key: r2i_key,
                tx_nonce_prefix: i2r_prefix,
                rx_nonce_prefix: r2i_prefix,
            },
            TrunkRole::Responder => DirectionalKeys {
                tx_key: r2i_key,
                rx_key: i2r_key,
                tx_nonce_prefix: r2i_prefix,
                rx_nonce_prefix: i2r_prefix,
            },
        };

        Self {
            session_id,
            vlan_id,
            remote_pop_id,
            role,
            keys,
            tx_counter: 0,
            replay_max_seq: None,
            replay_bitmap: 0,
        }
    }

    /// Shared 128-bit inter-POP trunk session ID.
    #[must_use]
    pub fn session_id(&self) -> &[u8; 16] {
        &self.session_id
    }

    /// Cloud VLAN (`VlanId`) carried on this trunk.
    #[must_use]
    pub fn vlan_id(&self) -> &VlanId {
        &self.vlan_id
    }

    /// Authenticated remote VPN POP ID on the other end of this trunk.
    #[must_use]
    pub fn remote_pop_id(&self) -> &str {
        &self.remote_pop_id
    }

    /// Trunk endpoint role.
    #[must_use]
    pub fn role(&self) -> TrunkRole {
        self.role
    }

    /// Encrypt a raw Cloud VLAN IPv4/IPv6 packet for transmission to `remote_pop_id`.
    pub fn encrypt_packet(&mut self, vlan_ip_packet: &[u8]) -> Result<EncryptedTransportFrame> {
        if self.tx_counter == u64::MAX {
            return Err(H2cError::Crypto(
                "POP trunk packet counter exhausted; rekey required".to_string(),
            ));
        }
        let counter = self.tx_counter;
        self.tx_counter += 1;

        let nonce = build_frame_nonce(&self.keys.tx_nonce_prefix, counter);
        let aad = build_frame_aad(&self.session_id, &self.vlan_id, counter);
        let ciphertext = seal(&self.keys.tx_key, &nonce, &aad, vlan_ip_packet)?;

        Ok(EncryptedTransportFrame {
            session_id: self.session_id,
            vlan_id: self.vlan_id,
            counter,
            ciphertext,
        })
    }

    /// Authenticate, anti-replay check (64-packet sliding window), and decapsulate a Cloud VLAN IP packet.
    pub fn decrypt_packet(&mut self, frame: &EncryptedTransportFrame) -> Result<Vec<u8>> {
        if frame.session_id != self.session_id || frame.vlan_id != self.vlan_id {
            return Err(H2cError::HandshakeError(
                "trunk session_id or vlan_id mismatch",
            ));
        }
        if !self.is_sequence_fresh(frame.counter) {
            return Err(H2cError::ReplayDetected(frame.counter));
        }

        let nonce = build_frame_nonce(&self.keys.rx_nonce_prefix, frame.counter);
        let aad = build_frame_aad(&self.session_id, &self.vlan_id, frame.counter);
        let plaintext = open(&self.keys.rx_key, &nonce, &aad, &frame.ciphertext)?;

        self.record_sequence(frame.counter);
        Ok(plaintext)
    }

    fn is_sequence_fresh(&self, seq: u64) -> bool {
        let Some(max_seq) = self.replay_max_seq else {
            return true;
        };
        if seq > max_seq {
            return true;
        }
        let diff = max_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.replay_bitmap & (1u64 << diff)) == 0
    }

    fn record_sequence(&mut self, seq: u64) {
        match self.replay_max_seq {
            None => {
                self.replay_max_seq = Some(seq);
                self.replay_bitmap = 1;
            }
            Some(max_seq) if seq > max_seq => {
                let shift = seq - max_seq;
                if shift >= 64 {
                    self.replay_bitmap = 1;
                } else {
                    self.replay_bitmap = (self.replay_bitmap << shift) | 1;
                }
                self.replay_max_seq = Some(seq);
            }
            Some(max_seq) => {
                let diff = max_seq - seq;
                if diff < 64 {
                    self.replay_bitmap |= 1u64 << diff;
                }
            }
        }
    }
}

fn build_frame_nonce(prefix: &[u8; 16], counter: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[0..16].copy_from_slice(prefix);
    nonce[16..24].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn build_frame_aad(session_id: &[u8; 16], vlan_id: &VlanId, counter: u64) -> [u8; 56] {
    let mut aad = [0u8; 56];
    aad[0..16].copy_from_slice(session_id);
    aad[16..48].copy_from_slice(vlan_id.as_bytes());
    aad[48..56].copy_from_slice(&counter.to_be_bytes());
    aad
}
