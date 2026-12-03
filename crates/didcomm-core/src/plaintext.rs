//! Plaintext message encoding: `application/didcomm-plain+json` or, for the
//! `didcomm/v2+cbor` profile, `application/didcomm-plain+cbor` -- "a CBOR mapping of
//! the same structure" (#463), with the same keys and value types.
//!
//! Messages are handled everywhere in this workspace as `serde_json::Value` (the
//! *JSON view*), whichever encoding they travel in. The two encodings differ in one
//! place: CBOR has a native byte string, JSON doesn't. Attachment data is where that
//! matters, so an attachment's bytes take whichever form its encoding carries best:
//!
//! - JSON wire and JSON view: `data.base64`, base64url text, as the spec defines it.
//! - CBOR wire: `data.binary`, a raw byte string. Encoding to CBOR turns every
//!   attachment's `data.base64` into `data.binary`; decoding turns it back.
//!
//! The two are the same field in two representations, so code above this module only
//! ever sees `data.base64`. A forward or pickup `delivery` carrying an already-packed
//! message, or a message carrying an image, puts the bytes in `data.base64` and gets
//! raw bytes on a CBOR wire for free. The attachment's `media_type` says what the bytes
//! are; the field name only says how they're represented. `data.binary` in a JSON view
//! (a caller building one by hand) is accepted and treated the same way. Any other CBOR
//! byte string decodes to its unpadded base64url text.
//!
//! # Bytes beside the message
//!
//! That keeps one shape for every caller, at the price of base64 in memory on a wire
//! that has none: a CBOR plaintext's `data.binary` is turned into text on decoding,
//! and text back into bytes on encoding. A caller moving large attachments (a file
//! chunk per message, say) can keep them out of the JSON view instead, in
//! [`Binaries`] (attachment `id` -> bytes) carried alongside it:
//!
//! - [`encode_with_binaries`]: an attachment whose `id` is in `Binaries` gets those
//!   bytes, as raw `data.binary` on CBOR, as `data.base64` on JSON (the one place
//!   base64 is made, since plain DIDComm v2 has no other way to carry them).
//! - [`decode_keeping_binaries`]: a CBOR plaintext's top-level attachments' raw
//!   `data.binary` go into `Binaries` and are left out of the JSON view; a JSON one's
//!   `data.base64` stays where it is.
//! - [`Binaries::attachment_bytes`]: an attachment's bytes from either place.
//!
//! [`encode`] and [`decode`] are unchanged: callers that don't ask never see
//! `Binaries`.

use std::borrow::Cow;
use std::collections::BTreeMap;

use ciborium::value::Integer;
use ciborium::Value as CborValue;
use didcomm_multiformats::multibase;
use serde_json::{Map, Number, Value};

use crate::crypto::Encoding;

pub const PLAIN_JSON_TYP: &str = "application/didcomm-plain+json";
pub const PLAIN_CBOR_TYP: &str = "application/didcomm-plain+cbor";

/// Errors encoding or decoding a plaintext message.
#[derive(Debug, thiserror::Error)]
pub enum PlaintextError {
    #[error("invalid plaintext JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid plaintext CBOR: {0}")]
    Cbor(String),
    #[error("invalid data.binary attachment: not a byte string")]
    AttachmentBinary,
    #[error("unrecognized message encoding (first byte {0:#04x})")]
    UnknownEncoding(u8),
    /// [`encode_with_binaries`] was given bytes for an attachment `id` the message's
    /// `attachments` don't have: they'd be dropped.
    #[error("no attachment with id {0:?} for its binary data")]
    UnmatchedBinary(String),
}

/// Attachment bytes kept beside a message's JSON view instead of inside it, by
/// attachment `id` (see the [module docs](self#bytes-beside-the-message)). The bytes
/// are owned: encoding moves them into the plaintext, decoding moves them out of it,
/// so neither copies them more than writing or reading the CBOR does.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Binaries(BTreeMap<String, Vec<u8>>);

impl Binaries {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the bytes for the attachment `id`, returning any it had.
    pub fn insert(&mut self, id: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Option<Vec<u8>> {
        self.0.insert(id.into(), bytes.into())
    }

    /// Builder-style [`insert`](Self::insert).
    pub fn with(mut self, id: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        self.insert(id, bytes);
        self
    }

    pub fn get(&self, id: &str) -> Option<&[u8]> {
        self.0.get(id).map(Vec::as_slice)
    }

    /// Take the bytes for the attachment `id` out, without copying them.
    pub fn remove(&mut self, id: &str) -> Option<Vec<u8>> {
        self.0.remove(id)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.0.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every attachment id and its bytes, in id order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.0.iter().map(|(id, b)| (id.as_str(), b.as_slice()))
    }

    /// An attachment's payload bytes: those kept here under its `id`, else what
    /// [`attachment_bytes`] reads from the attachment itself (`data.base64`, ...).
    /// Borrowed when they're here, decoded when they're not.
    pub fn attachment_bytes<'a>(&'a self, attachment: &Value) -> Option<Cow<'a, [u8]>> {
        attachment["id"]
            .as_str()
            .and_then(|id| self.get(id))
            .map(Cow::Borrowed)
            .or_else(|| attachment_bytes(attachment).map(Cow::Owned))
    }

    /// [`attachment_bytes`](Self::attachment_bytes), taking the bytes out of here
    /// rather than borrowing them (no copy when they're here).
    pub fn take_attachment_bytes(&mut self, attachment: &Value) -> Option<Vec<u8>> {
        attachment["id"]
            .as_str()
            .and_then(|id| self.remove(id))
            .or_else(|| attachment_bytes(attachment))
    }
}

/// Ids and lengths only: the bytes may be megabytes.
impl std::fmt::Debug for Binaries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(id, b)| (id, b.len())))
            .finish()
    }
}

impl FromIterator<(String, Vec<u8>)> for Binaries {
    fn from_iter<I: IntoIterator<Item = (String, Vec<u8>)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl IntoIterator for Binaries {
    type Item = (String, Vec<u8>);
    type IntoIter = std::collections::btree_map::IntoIter<String, Vec<u8>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Serialize a message in the given plaintext `encoding`. A top-level `typ` naming a
/// DIDComm plaintext media type is rewritten to match the encoding actually used.
pub fn encode(message: &Value, encoding: Encoding) -> Result<Vec<u8>, PlaintextError> {
    encode_with_binaries(message, Binaries::new(), encoding)
}

/// [`encode`], with the payload of each top-level attachment whose `id` is in
/// `binaries` taken from there (whatever bytes its `data` holds itself are replaced):
/// raw `data.binary` for CBOR, moved in without a copy or any base64, and
/// `data.base64` for JSON. An attachment with no `data` gets one. Bytes for an `id`
/// no attachment has are an error ([`PlaintextError::UnmatchedBinary`]).
pub fn encode_with_binaries(
    message: &Value,
    mut binaries: Binaries,
    encoding: Encoding,
) -> Result<Vec<u8>, PlaintextError> {
    let mut message = message.clone();
    if let Some(Value::String(typ)) = message.get_mut("typ") {
        if typ == PLAIN_JSON_TYP || typ == PLAIN_CBOR_TYP {
            *typ = match encoding {
                Encoding::Json => PLAIN_JSON_TYP,
                Encoding::Cbor => PLAIN_CBOR_TYP,
            }
            .to_string();
        }
    }
    match encoding {
        Encoding::Json => {
            inline_binaries(&mut message, &mut binaries);
            unmatched(binaries)?;
            binary_attachments_to_base64(&mut message);
            Ok(serde_json::to_vec(&message)?)
        }
        Encoding::Cbor => {
            let value = match &message {
                Value::Object(map) => object_to_cbor(map, Some(&mut binaries))?,
                other => json_to_cbor(other)?,
            };
            unmatched(binaries)?;
            let mut out = Vec::new();
            ciborium::into_writer(&value, &mut out)
                .map_err(|e| PlaintextError::Cbor(e.to_string()))?;
            Ok(out)
        }
    }
}

/// Parse a plaintext message of either encoding into its JSON view, also reporting
/// which encoding it was.
pub fn decode(bytes: &[u8]) -> Result<(Value, Encoding), PlaintextError> {
    decode_inner(bytes, None)
}

/// [`decode`], keeping a CBOR plaintext's attachment bytes out of the JSON view: each
/// top-level attachment's raw `data.binary` is moved into the returned [`Binaries`]
/// under the attachment's `id`, and its `data` keeps only its other fields (no
/// `base64` is made). An attachment with no `id`, or one repeating an earlier id,
/// gets `data.base64` as [`decode`] gives it. A JSON plaintext decodes as [`decode`]
/// decodes it, `data.base64` and all, with no `Binaries`: read an attachment's bytes
/// with [`Binaries::attachment_bytes`] and either comes out the same.
pub fn decode_keeping_binaries(
    bytes: &[u8],
) -> Result<(Value, Encoding, Binaries), PlaintextError> {
    let mut binaries = Binaries::new();
    let (value, encoding) = decode_inner(bytes, Some(&mut binaries))?;
    Ok((value, encoding, binaries))
}

fn decode_inner(
    bytes: &[u8],
    binaries: Option<&mut Binaries>,
) -> Result<(Value, Encoding), PlaintextError> {
    match Encoding::detect(bytes)
        .map_err(|_| PlaintextError::UnknownEncoding(bytes.first().copied().unwrap_or(0)))?
    {
        Encoding::Json => Ok((serde_json::from_slice(bytes)?, Encoding::Json)),
        Encoding::Cbor => {
            let value: CborValue =
                ciborium::from_reader(bytes).map_err(|e| PlaintextError::Cbor(e.to_string()))?;
            let value = match (value, binaries) {
                (CborValue::Map(entries), Some(binaries)) => message_from_cbor(entries, binaries)?,
                (value, _) => cbor_to_json(value, false)?,
            };
            Ok((value, Encoding::Cbor))
        }
    }
}

/// The payload bytes of an attachment, from `data.base64` (either alphabet, padded or
/// not), `data.binary` (base64url in a JSON view) or `data.json` (re-serialized as JSON).
pub fn attachment_bytes(attachment: &Value) -> Option<Vec<u8>> {
    let data = &attachment["data"];
    if let Some(b64) = data["base64"].as_str().or_else(|| data["binary"].as_str()) {
        return decode_lenient_base64(b64);
    }
    if data["json"].is_object() {
        return serde_json::to_vec(&data["json"]).ok();
    }
    None
}

/// An attachment `data` object for an already-packed DIDComm message: `{"json": ...}`
/// for a JSON one, `{"base64": <base64url>}` for a CBOR one, which a CBOR plaintext
/// carries as raw `data.binary` (see the module docs).
pub fn packed_message_attachment_data(
    packed: &[u8],
) -> Result<(&'static str, Value), PlaintextError> {
    match Encoding::detect(packed)
        .map_err(|_| PlaintextError::UnknownEncoding(packed.first().copied().unwrap_or(0)))?
    {
        Encoding::Json => Ok((
            "application/didcomm-encrypted+json",
            serde_json::json!({ "json": serde_json::from_slice::<Value>(packed)? }),
        )),
        Encoding::Cbor => Ok((
            "application/didcomm-encrypted+cbor",
            serde_json::json!({ "base64": multibase::encode(packed) }),
        )),
    }
}

/// Lenient: base64url or standard alphabet, padded or not -- other senders vary.
fn decode_lenient_base64(b64: &str) -> Option<Vec<u8>> {
    let normalized: String = b64
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    multibase::decode(normalized).ok()
}

/// A hand-built JSON view may say `data.binary`; plain DIDComm v2 only has `data.base64`.
fn binary_attachments_to_base64(message: &mut Value) {
    let Some(Value::Array(attachments)) = message.get_mut("attachments") else {
        return;
    };
    for attachment in attachments {
        if let Some(Value::Object(data)) = attachment.get_mut("data") {
            if let Some(binary) = data.remove("binary") {
                data.entry("base64").or_insert(binary);
            }
        }
    }
}

/// For a JSON plaintext: each top-level attachment whose `id` is in `binaries` gets
/// those bytes as `data.base64` (the one place [`encode_with_binaries`] writes base64).
fn inline_binaries(message: &mut Value, binaries: &mut Binaries) {
    if binaries.is_empty() {
        return;
    }
    let Some(Value::Array(attachments)) = message.get_mut("attachments") else {
        return;
    };
    for attachment in attachments {
        let Some(bytes) = attachment["id"].as_str().and_then(|id| binaries.remove(id)) else {
            continue;
        };
        let Value::Object(fields) = attachment else {
            continue;
        };
        let data = fields
            .entry("data")
            .or_insert_with(|| Value::Object(Map::new()));
        if !data.is_object() {
            *data = Value::Object(Map::new());
        }
        let data = data.as_object_mut().expect("made an object above");
        data.remove("binary");
        data.insert("base64".into(), Value::String(multibase::encode(bytes)));
    }
}

/// Bytes [`encode_with_binaries`] found no attachment for.
fn unmatched(binaries: Binaries) -> Result<(), PlaintextError> {
    match binaries.into_iter().next() {
        Some((id, _)) => Err(PlaintextError::UnmatchedBinary(id)),
        None => Ok(()),
    }
}

/// An attachment's `data` object for a CBOR plaintext: its bytes (`base64`, or
/// `binary` from a hand-built view) become a raw `binary` byte string. A `base64`
/// value that isn't base64 at all stays as it was, as text, rather than failing the
/// whole message. `given` bytes (from [`Binaries`]) replace whatever the view holds.
fn attachment_data_to_cbor(
    data: &Map<String, Value>,
    given: Option<Vec<u8>>,
) -> Result<CborValue, PlaintextError> {
    let bytes = match (given, data.get("binary").or_else(|| data.get("base64"))) {
        (Some(given), _) => Some(given),
        (None, Some(Value::String(b64))) => decode_lenient_base64(b64),
        (None, Some(_)) if data.contains_key("binary") => {
            return Err(PlaintextError::AttachmentBinary)
        }
        _ => None,
    };
    let mut entries = Vec::with_capacity(data.len());
    for (k, v) in data {
        match (k.as_str(), &bytes) {
            ("binary" | "base64", Some(_)) => continue,
            _ => entries.push((CborValue::Text(k.clone()), json_to_cbor(v)?)),
        }
    }
    if let Some(bytes) = bytes {
        entries.push((CborValue::Text("binary".into()), CborValue::Bytes(bytes)));
    }
    Ok(CborValue::Map(entries))
}

fn json_to_cbor(value: &Value) -> Result<CborValue, PlaintextError> {
    Ok(match value {
        Value::Null => CborValue::Null,
        Value::Bool(b) => CborValue::Bool(*b),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                CborValue::Integer(Integer::from(u))
            } else if let Some(i) = n.as_i64() {
                CborValue::Integer(Integer::from(i))
            } else {
                CborValue::Float(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        Value::String(s) => CborValue::Text(s.clone()),
        Value::Array(items) => {
            CborValue::Array(items.iter().map(json_to_cbor).collect::<Result<_, _>>()?)
        }
        Value::Object(map) => object_to_cbor(map, None)?,
    })
}

/// A JSON object as a CBOR map. `binaries` is given only for the message itself: its
/// `attachments` are the ones [`Binaries`] ids name.
fn object_to_cbor(
    map: &Map<String, Value>,
    mut binaries: Option<&mut Binaries>,
) -> Result<CborValue, PlaintextError> {
    Ok(CborValue::Map(
        map.iter()
            .map(|(k, v)| {
                let v = if k == "attachments" {
                    attachments_to_cbor(v, binaries.as_deref_mut())?
                } else {
                    json_to_cbor(v)?
                };
                Ok((CborValue::Text(k.clone()), v))
            })
            .collect::<Result<_, PlaintextError>>()?,
    ))
}

/// `attachments` is the one place attachment `data` is special-cased.
fn attachments_to_cbor(
    value: &Value,
    mut binaries: Option<&mut Binaries>,
) -> Result<CborValue, PlaintextError> {
    let Value::Array(items) = value else {
        return json_to_cbor(value);
    };
    Ok(CborValue::Array(
        items
            .iter()
            .map(|attachment| match attachment {
                Value::Object(fields) => {
                    let mut given = binaries.as_deref_mut().and_then(|binaries| {
                        fields
                            .get("id")
                            .and_then(Value::as_str)
                            .and_then(|id| binaries.remove(id))
                    });
                    let mut entries = fields
                        .iter()
                        .map(|(k, v)| {
                            let v = match (k.as_str(), v) {
                                ("data", Value::Object(data)) => {
                                    attachment_data_to_cbor(data, given.take())?
                                }
                                ("data", _) if given.is_some() => {
                                    attachment_data_to_cbor(&Map::new(), given.take())?
                                }
                                _ => json_to_cbor(v)?,
                            };
                            Ok((CborValue::Text(k.clone()), v))
                        })
                        .collect::<Result<Vec<_>, PlaintextError>>()?;
                    if let Some(given) = given {
                        entries.push((
                            CborValue::Text("data".into()),
                            attachment_data_to_cbor(&Map::new(), Some(given))?,
                        ));
                    }
                    Ok(CborValue::Map(entries))
                }
                other => json_to_cbor(other),
            })
            .collect::<Result<_, _>>()?,
    ))
}

/// `in_attachments` is true for the items of an `attachments` array, whose
/// `data.binary` comes back as `data.base64` (the inverse of [`attachments_to_cbor`]).
/// Takes the value apart rather than copying out of it.
fn cbor_to_json(value: CborValue, in_attachments: bool) -> Result<Value, PlaintextError> {
    Ok(match value {
        CborValue::Null => Value::Null,
        CborValue::Bool(b) => Value::Bool(b),
        CborValue::Integer(i) => {
            let i = i128::from(i);
            if let Ok(u) = u64::try_from(i) {
                Value::Number(u.into())
            } else if let Ok(s) = i64::try_from(i) {
                Value::Number(s.into())
            } else {
                return Err(PlaintextError::Cbor("integer out of range".into()));
            }
        }
        CborValue::Float(f) => Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        CborValue::Text(s) => Value::String(s),
        CborValue::Bytes(b) => Value::String(multibase::encode(b)),
        CborValue::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| cbor_to_json(v, false))
                .collect::<Result<_, _>>()?,
        ),
        CborValue::Map(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                let k = text_key(k)?;
                let v = match (k.as_str(), v) {
                    ("attachments", CborValue::Array(items)) => Value::Array(
                        items
                            .into_iter()
                            .map(|a| cbor_to_json(a, true))
                            .collect::<Result<_, _>>()?,
                    ),
                    ("data", v) if in_attachments => {
                        let mut data = cbor_to_json(v, false)?;
                        if let Value::Object(fields) = &mut data {
                            binary_to_base64(fields);
                        }
                        data
                    }
                    (_, v) => cbor_to_json(v, false)?,
                };
                map.insert(k, v);
            }
            Value::Object(map)
        }
        CborValue::Tag(_, inner) => cbor_to_json(*inner, in_attachments)?,
        _ => return Err(PlaintextError::Cbor("unsupported CBOR value".into())),
    })
}

/// A whole CBOR plaintext for [`decode_keeping_binaries`]: as [`cbor_to_json`] gives
/// it, but with its top-level attachments' raw bytes moved into `binaries`.
fn message_from_cbor(
    entries: Vec<(CborValue, CborValue)>,
    binaries: &mut Binaries,
) -> Result<Value, PlaintextError> {
    let mut map = Map::new();
    for (k, v) in entries {
        let k = text_key(k)?;
        let v = match (k.as_str(), v) {
            ("attachments", CborValue::Array(items)) => Value::Array(
                items
                    .into_iter()
                    .map(|a| attachment_from_cbor(a, binaries))
                    .collect::<Result<_, _>>()?,
            ),
            (_, v) => cbor_to_json(v, false)?,
        };
        map.insert(k, v);
    }
    Ok(Value::Object(map))
}

/// One attachment, its `data.binary` byte string moved into `binaries` under its `id`
/// -- or, with no usable id, left in `data.base64` as [`cbor_to_json`] leaves it.
fn attachment_from_cbor(
    attachment: CborValue,
    binaries: &mut Binaries,
) -> Result<Value, PlaintextError> {
    let CborValue::Map(entries) = attachment else {
        return cbor_to_json(attachment, true);
    };
    let mut map = Map::new();
    let mut raw = None;
    for (k, v) in entries {
        let k = text_key(k)?;
        let v = match (k.as_str(), v) {
            ("data", CborValue::Map(data_entries)) => {
                let mut data = Map::new();
                for (dk, dv) in data_entries {
                    let dk = text_key(dk)?;
                    match (dk.as_str(), dv) {
                        ("binary", CborValue::Bytes(bytes)) => raw = Some(bytes),
                        (_, dv) => {
                            data.insert(dk, cbor_to_json(dv, false)?);
                        }
                    }
                }
                binary_to_base64(&mut data);
                Value::Object(data)
            }
            ("data", v) => {
                let mut data = cbor_to_json(v, false)?;
                if let Value::Object(fields) = &mut data {
                    binary_to_base64(fields);
                }
                data
            }
            (_, v) => cbor_to_json(v, false)?,
        };
        map.insert(k, v);
    }
    if let Some(raw) = raw {
        match map.get("id").and_then(Value::as_str) {
            Some(id) if !binaries.contains(id) => {
                binaries.insert(id, raw);
            }
            _ => {
                if let Some(Value::Object(data)) = map.get_mut("data") {
                    data.entry("base64")
                        .or_insert_with(|| Value::String(multibase::encode(raw)));
                }
            }
        }
    }
    Ok(Value::Object(map))
}

/// A view's `data.binary` is spelled `data.base64` (see the module docs).
fn binary_to_base64(data: &mut Map<String, Value>) {
    if let Some(binary) = data.remove("binary") {
        data.entry("base64").or_insert(binary);
    }
}

fn text_key(key: CborValue) -> Result<String, PlaintextError> {
    match key {
        CborValue::Text(k) => Ok(k),
        _ => Err(PlaintextError::Cbor(
            "plaintext map keys must be text".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PACKED: [u8; 4] = [0xd8, 0x60, 0x84, 0x00];

    fn forward_with_packed_cbor_attachment() -> Value {
        json!({
            "typ": PLAIN_JSON_TYP,
            "type": "https://didcomm.org/routing/2.0/forward",
            "id": "1",
            "to": ["did:example:mediator"],
            "created_time": 1_700_000_000u64,
            "body": {"next": "did:example:bob"},
            "attachments": [{
                "id": "a",
                "media_type": "application/didcomm-encrypted+cbor",
                "data": packed_message_attachment_data(&PACKED).unwrap().1,
            }],
        })
    }

    fn cbor_attachment_data(bytes: &[u8], index: usize) -> Vec<(CborValue, CborValue)> {
        let raw: CborValue = ciborium::from_reader(bytes).unwrap();
        let CborValue::Map(top) = &raw else { panic!() };
        let attachments = &top
            .iter()
            .find(|(k, _)| k == &CborValue::Text("attachments".into()))
            .unwrap()
            .1;
        let CborValue::Array(attachments) = attachments else {
            panic!()
        };
        let CborValue::Map(att) = &attachments[index] else {
            panic!()
        };
        let data = &att
            .iter()
            .find(|(k, _)| k == &CborValue::Text("data".into()))
            .unwrap()
            .1;
        let CborValue::Map(data) = data else { panic!() };
        data.clone()
    }

    #[test]
    fn cbor_plaintext_carries_attachment_bytes_as_raw_data_binary_and_round_trips() {
        let message = forward_with_packed_cbor_attachment();
        assert_eq!(
            message["attachments"][0]["data"],
            json!({"base64": multibase::encode(PACKED)})
        );
        let bytes = encode(&message, Encoding::Cbor).unwrap();
        assert!((0xa0..=0xbf).contains(&bytes[0]), "a CBOR map");
        assert_eq!(
            cbor_attachment_data(&bytes, 0),
            vec![(
                CborValue::Text("binary".into()),
                CborValue::Bytes(PACKED.to_vec())
            )]
        );

        let (decoded, encoding) = decode(&bytes).unwrap();
        assert_eq!(encoding, Encoding::Cbor);
        assert_eq!(decoded["typ"], PLAIN_CBOR_TYP);
        assert_eq!(
            decoded["attachments"][0]["data"],
            message["attachments"][0]["data"]
        );
        assert_eq!(decoded["created_time"], 1_700_000_000u64);
        assert_eq!(
            attachment_bytes(&decoded["attachments"][0]).unwrap(),
            PACKED
        );
    }

    #[test]
    fn json_plaintext_keeps_standard_data_base64() {
        let bytes = encode(&forward_with_packed_cbor_attachment(), Encoding::Json).unwrap();
        let (decoded, encoding) = decode(&bytes).unwrap();
        assert_eq!(encoding, Encoding::Json);
        assert_eq!(
            decoded["attachments"][0]["data"],
            json!({"base64": multibase::encode(PACKED)})
        );
        assert_eq!(
            attachment_bytes(&decoded["attachments"][0]).unwrap(),
            PACKED
        );
    }

    /// Any binary attachment -- an image here, padded standard base64 as some senders
    /// write it -- goes raw in CBOR, keeping its other `data` fields; a hand-built
    /// `data.binary` is accepted and becomes `data.base64` on a JSON wire.
    #[test]
    fn every_binary_attachment_goes_raw_in_cbor() {
        let png = [0x89, b'P', b'N', b'G', 0xfb, 0xff];
        let message = json!({
            "type": "https://didcomm.org/user-profile/1.0/profile",
            "id": "1",
            "body": {},
            "attachments": [
                {"id": "pic", "media_type": "image/png", "data": {"base64": "iVBOR/v/", "hash": "zQm"}},
                {"id": "doc", "media_type": "application/json", "data": {"json": {"a": 1}}},
                {"id": "raw", "data": {"binary": multibase::encode(png)}},
            ],
        });
        let bytes = encode(&message, Encoding::Cbor).unwrap();
        let pic = cbor_attachment_data(&bytes, 0);
        assert!(pic.contains(&(
            CborValue::Text("binary".into()),
            CborValue::Bytes(png.to_vec())
        )));
        assert!(pic.contains(&(
            CborValue::Text("hash".into()),
            CborValue::Text("zQm".into())
        )));
        assert!(!pic
            .iter()
            .any(|(k, _)| k == &CborValue::Text("base64".into())));

        let (decoded, _) = decode(&bytes).unwrap();
        for i in [0, 2] {
            assert_eq!(
                decoded["attachments"][i]["data"]["base64"],
                multibase::encode(png)
            );
            assert!(decoded["attachments"][i]["data"].get("binary").is_none());
        }
        assert_eq!(decoded["attachments"][1]["data"], json!({"json": {"a": 1}}));

        let (json_view, _) = decode(&encode(&message, Encoding::Json).unwrap()).unwrap();
        assert_eq!(
            json_view["attachments"][2]["data"],
            json!({"base64": multibase::encode(png)})
        );
    }

    fn piece_message() -> Value {
        json!({
            "type": "https://example.org/test-pieces/1.0/piece",
            "id": "1",
            "body": {"index": 0},
            "attachments": [
                {"id": "piece", "media_type": "application/octet-stream", "data": {"hash": "zQm"}},
                {"id": "nodata"},
                {"id": "doc", "data": {"json": {"a": 1}}},
            ],
        })
    }

    /// Bytes from `Binaries` go raw into a CBOR plaintext (replacing whatever the view
    /// held), come back out beside the message with no base64 in it, and the old
    /// `decode` still gives `data.base64`.
    #[test]
    fn binaries_go_raw_in_cbor_and_come_back_beside_the_message() {
        let piece: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let binaries = Binaries::new()
            .with("piece", piece.clone())
            .with("nodata", vec![1, 2, 3]);
        let bytes = encode_with_binaries(&piece_message(), binaries, Encoding::Cbor).unwrap();
        let data = cbor_attachment_data(&bytes, 0);
        assert!(data.contains(&(
            CborValue::Text("binary".into()),
            CborValue::Bytes(piece.clone())
        )));
        assert!(data.contains(&(
            CborValue::Text("hash".into()),
            CborValue::Text("zQm".into())
        )));
        assert_eq!(
            cbor_attachment_data(&bytes, 1),
            vec![(
                CborValue::Text("binary".into()),
                CborValue::Bytes(vec![1, 2, 3])
            )]
        );

        let (view, encoding, binaries) = decode_keeping_binaries(&bytes).unwrap();
        assert_eq!(encoding, Encoding::Cbor);
        assert_eq!(binaries.get("piece"), Some(piece.as_slice()));
        assert_eq!(binaries.get("nodata"), Some([1u8, 2, 3].as_slice()));
        assert_eq!(binaries.len(), 2);
        assert_eq!(view["attachments"][0]["data"], json!({"hash": "zQm"}));
        assert_eq!(view["attachments"][1]["data"], json!({}));
        assert_eq!(view["attachments"][2]["data"], json!({"json": {"a": 1}}));
        assert_eq!(
            binaries.attachment_bytes(&view["attachments"][0]).unwrap(),
            piece.as_slice()
        );
        assert_eq!(
            binaries.attachment_bytes(&view["attachments"][2]).unwrap(),
            br#"{"a":1}"#.as_slice()
        );

        let (old, _) = decode(&bytes).unwrap();
        assert_eq!(
            old["attachments"][0]["data"],
            json!({"hash": "zQm", "base64": multibase::encode(&piece)})
        );
        assert!(Binaries::new()
            .attachment_bytes(&old["attachments"][0])
            .is_some_and(|b| b == piece.as_slice()));
    }

    /// Plain DIDComm v2 has nowhere else for the bytes: they're written as
    /// `data.base64`, and decoding keeps them there.
    #[test]
    fn binaries_become_data_base64_in_json() {
        let binaries = Binaries::new().with("piece", vec![0xfb, 0xff, 0x00]);
        let bytes = encode_with_binaries(&piece_message(), binaries, Encoding::Json).unwrap();
        let (view, encoding, binaries) = decode_keeping_binaries(&bytes).unwrap();
        assert_eq!(encoding, Encoding::Json);
        assert!(binaries.is_empty());
        assert_eq!(
            view["attachments"][0]["data"],
            json!({"hash": "zQm", "base64": multibase::encode([0xfb, 0xff, 0x00])})
        );
        assert_eq!(
            binaries.attachment_bytes(&view["attachments"][0]).unwrap(),
            [0xfb, 0xff, 0x00].as_slice()
        );
    }

    #[test]
    fn binaries_for_no_attachment_are_an_error() {
        for encoding in [Encoding::Json, Encoding::Cbor] {
            let binaries = Binaries::new().with("missing", vec![1]);
            assert!(matches!(
                encode_with_binaries(&piece_message(), binaries, encoding),
                Err(PlaintextError::UnmatchedBinary(id)) if id == "missing"
            ));
        }
    }

    /// Bytes with no id to keep them under -- or one already taken -- stay in the
    /// view as `data.base64`; nested attachments are not the message's.
    #[test]
    fn bytes_with_no_usable_id_stay_in_the_view() {
        let message = json!({
            "id": "1", "type": "t",
            "body": {"attachments": [{"id": "x", "data": {"base64": multibase::encode([7])}}]},
            "attachments": [
                {"data": {"base64": multibase::encode([1])}},
                {"id": "a", "data": {"base64": multibase::encode([2])}},
                {"id": "a", "data": {"base64": multibase::encode([3])}},
            ],
        });
        let bytes = encode(&message, Encoding::Cbor).unwrap();
        let (view, _, binaries) = decode_keeping_binaries(&bytes).unwrap();
        assert_eq!(
            binaries.iter().collect::<Vec<_>>(),
            vec![("a", [2u8].as_slice())]
        );
        assert_eq!(
            view["attachments"][0]["data"]["base64"],
            multibase::encode([1])
        );
        assert_eq!(view["attachments"][1]["data"], json!({}));
        assert_eq!(
            view["attachments"][2]["data"]["base64"],
            multibase::encode([3])
        );
        assert_eq!(view["body"], message["body"]);
    }

    /// Text that isn't base64 can't become bytes; it stays as text rather than failing.
    #[test]
    fn undecodable_base64_stays_text() {
        let message = json!({"id": "1", "type": "t", "body": {}, "attachments": [{"data": {"base64": "not base64!"}}]});
        let (decoded, _) = decode(&encode(&message, Encoding::Cbor).unwrap()).unwrap();
        assert_eq!(
            decoded["attachments"][0]["data"],
            json!({"base64": "not base64!"})
        );
    }
}
