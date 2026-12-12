//! Issuer-signed ArcaneChat supporter badge credentials.
//!
//! The credential payload is signed byte-for-byte with the sender's existing
//! Delta Chat/OpenPGP account key. The ArcaneChat issuer public key is pinned in
//! this crate so credentials can be verified even when the issuer is not a
//! contact of the recipient who later sees the profile update.

use std::io::Cursor;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pgp::composed::{Deserializable, DetachedSignature};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::Password;
use rand_old::thread_rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::chat::{self, ChatId};
use crate::contact::{Contact, ContactId};
use crate::context::Context;
use crate::events::EventType;
use crate::key::{self, DcKey, SignedPublicKey, SignedSecretKey};
use crate::message::{Message, MsgId};
use crate::mimeparser::SystemMessage;
use crate::config::Config;
use crate::param::Param;

const ISSUER_FINGERPRINT: &str = "0A45953086F0C166D3BAF1D4BB2025496E4C2704";
const MAX_BADGE_PAYLOAD_BYTES: usize = 4096;
const MAX_BADGE_ENVELOPE_BYTES: usize = 16384;
const ISSUER_PUBLIC_KEY_ASC: &str = include_str!("../assets/arcanechat-badge-issuer.asc");

/// Wire representation of a badge credential. `payload` is signed exactly as
/// supplied to `send_badge`; the wrapper itself is only a transport envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedBadge {
    payload: String,
    signature: String,
}

/// Returns whether a fingerprint belongs to the ArcaneChat badge issuer.
pub fn is_official_issuer_fingerprint(fingerprint: &str) -> bool {
    fingerprint.eq_ignore_ascii_case(ISSUER_FINGERPRINT)
}

fn issuer_public_key() -> Result<SignedPublicKey> {
    let (key, _) = SignedPublicKey::from_armor_single(Cursor::new(ISSUER_PUBLIC_KEY_ASC))
        .context("cannot parse embedded ArcaneChat badge issuer key")?;
    ensure!(
        key.dc_fingerprint()
            .hex()
            .eq_ignore_ascii_case(ISSUER_FINGERPRINT),
        "embedded ArcaneChat badge issuer key has an unexpected fingerprint"
    );
    Ok(key)
}

fn payload_subject(payload: &str) -> Result<String> {
    ensure!(
        payload.len() <= MAX_BADGE_PAYLOAD_BYTES,
        "badge payload is too large"
    );
    let value: Value = serde_json::from_str(payload).context("badge payload is not valid JSON")?;
    let object = value
        .as_object()
        .context("badge payload must be a JSON object")?;
    let subject = object
        .get("id")
        .and_then(Value::as_str)
        .context("badge payload must contain a string `id`")?;
    ensure!(!subject.is_empty(), "badge `id` must not be empty");
    let tier = object
        .get("tier")
        .and_then(Value::as_str)
        .context("badge payload must contain a string `tier`")?;
    ensure!(!tier.is_empty(), "badge `tier` must not be empty");
    let expires_at = object
        .get("expires_at")
        .and_then(Value::as_u64)
        .context("badge payload must contain an integer `expires_at`")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ensure!(expires_at > now, "badge credential has expired");
    Ok(subject.to_owned())
}

fn check_subject(payload: &str, expected_subject: &str) -> Result<()> {
    let subject = payload_subject(payload)?;
    ensure!(
        subject.eq_ignore_ascii_case(expected_subject),
        "badge subject fingerprint does not match the profile"
    );
    Ok(())
}

fn sign_payload(payload: &str, secret_key: &SignedSecretKey) -> Result<String> {
    ensure!(
        payload.len() <= MAX_BADGE_PAYLOAD_BYTES,
        "badge payload is too large"
    );
    ensure!(
        secret_key
            .dc_fingerprint()
            .hex()
            .eq_ignore_ascii_case(ISSUER_FINGERPRINT),
        "only the official ArcaneChat account can issue badge credentials"
    );
    payload_subject(payload)?;

    let signature = DetachedSignature::sign_binary_data(
        thread_rng(),
        &secret_key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        payload.as_bytes(),
    )?;
    let signature = signature.to_armored_string(Default::default())?;
    Ok(serde_json::to_string(&SignedBadge {
        payload: payload.to_owned(),
        signature,
    })?)
}

/// Verify a JSON-encoded transport envelope against the pinned issuer key and
/// ensure its signed `id` is the expected fingerprint.
pub fn verify_credential(envelope: &str, expected_subject: &str) -> Result<String> {
    ensure!(
        envelope.len() <= MAX_BADGE_ENVELOPE_BYTES,
        "badge envelope is too large"
    );
    let signed_badge: SignedBadge =
        serde_json::from_str(envelope).context("badge envelope is not valid JSON")?;
    check_subject(&signed_badge.payload, expected_subject)?;

    let signature = DetachedSignature::from_armor_single(Cursor::new(&signed_badge.signature))?.0;
    let issuer_key = issuer_public_key()?;
    signature
        .verify(&issuer_key.primary_key, signed_badge.payload.as_bytes())
        .context("badge signature verification failed")?;
    Ok(signed_badge.payload)
}

/// Signs a badge JSON string with the active account key and sends it as a
/// hidden, encrypted badge-grant message to `contact_id`.
pub async fn send_badge(context: &Context, contact_id: ContactId, payload: &str) -> Result<MsgId> {
    ensure!(
        !contact_id.is_special(),
        "cannot issue a badge to a special contact"
    );
    let recipient_fingerprint = crate::contact::get_contact_fingerprint(context, contact_id)
        .await?
        .context("badge recipient must be a fingerprint-identified contact")?;
    check_subject(payload, &recipient_fingerprint)?;

    let secret_key = key::load_self_secret_key(context).await?;
    let envelope = sign_payload(payload, &secret_key)?;
    // Encode the JSON envelope to keep MIME newline normalization from changing
    // the exact payload bytes covered by the detached signature.
    let wire_payload = URL_SAFE_NO_PAD.encode(envelope.as_bytes());

    let chat_id = ChatId::create_for_contact(context, contact_id).await?;
    let mut message = Message::new_text(wire_payload);
    message.param.set_cmd(SystemMessage::BadgeGrant);
    message.param.set_int(Param::GuaranteeE2ee, 1);
    message.hidden = true;
    let msg_id = chat::send_msg(context, chat_id, &mut message).await?;
    // The issuer should immediately see the badge on the recipient's local
    // contact profile; it must not depend on the recipient advertising it back.
    set_profile_badge(context, contact_id, &envelope).await?;
    Ok(msg_id)
}

/// Process a received badge-grant message. Invalid credentials are not applied.
pub(crate) async fn receive_grant(
    context: &Context,
    envelope: &str,
    message_signer_fingerprint: &str,
) -> Result<()> {
    ensure!(
        message_signer_fingerprint.eq_ignore_ascii_case(ISSUER_FINGERPRINT),
        "badge grant message was not sent by the official ArcaneChat account"
    );
    let bytes = URL_SAFE_NO_PAD
        .decode(envelope.trim())
        .context("invalid base64 in badge grant")?;
    let envelope = std::str::from_utf8(&bytes).context("badge envelope is not UTF-8")?;
    let self_fingerprint = key::self_fingerprint(context).await?.to_owned();
    let _payload = verify_credential(envelope, &self_fingerprint)?;
    set_profile_badge(context, ContactId::SELF, envelope).await
}

/// Verify and apply a badge advertised with a sender's profile data.
pub(crate) async fn receive_profile_badge(
    context: &Context,
    contact_id: ContactId,
    encoded_envelope: &str,
) -> Result<()> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded_envelope)
        .context("invalid base64 in Chat-User-Badge")?;
    let envelope = std::str::from_utf8(&bytes).context("badge envelope is not UTF-8")?;
    let subject = crate::contact::get_contact_fingerprint(context, contact_id)
        .await?
        .context("badge profile sender is not fingerprint-identified")?;
    let _payload = verify_credential(envelope, &subject)?;
    set_profile_badge(context, contact_id, envelope).await
}

async fn set_profile_badge(context: &Context, contact_id: ContactId, envelope: &str) -> Result<()> {
    let mut contact = Contact::get_by_id(context, contact_id).await?;
    if contact.param.get(Param::ProfileBadge) == Some(envelope) {
        return Ok(());
    }
    contact.param.set(Param::ProfileBadge, envelope.to_owned());
    contact.update_param(context).await?;
    context.emit_event(EventType::ContactsChanged(Some(contact_id)));
    Ok(())
}

/// Return the credential only when the user has opted in to profile advertisement.
pub(crate) async fn self_badge(context: &Context) -> Result<Option<String>> {
    let contact = Contact::get_by_id(context, ContactId::SELF).await?;
    if !context.get_config_bool(Config::AdvertiseBadge).await? {
        return Ok(None);
    }
    let Some(envelope) = contact.param.get(Param::ProfileBadge) else {
        return Ok(None);
    };
    let fingerprint = key::self_fingerprint(context).await?;
    if verify_credential(envelope, &fingerprint).is_err() {
        return Ok(None);
    }
    Ok(Some(envelope.to_owned()))
}

/// Encode the transport envelope for a single-line profile header.
pub(crate) fn encode_profile_badge(envelope: &str) -> String {
    URL_SAFE_NO_PAD.encode(envelope.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::DcKey;

    #[test]
    fn embedded_issuer_key_matches_pinned_fingerprint() {
        let key = issuer_public_key().unwrap();
        assert_eq!(key.dc_fingerprint().hex(), ISSUER_FINGERPRINT);
    }

    #[test]
    fn validates_minimal_payload_schema_and_subject() {
        let payload = r#"{"id":"aabbcc","tier":"gold","expires_at":1800000000}"#;
        assert_eq!(payload_subject(payload).unwrap(), "aabbcc");
        check_subject(payload, "AABBCC").unwrap();
        assert!(check_subject(payload, "FFEEDD").is_err());
    }
}
