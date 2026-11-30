use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose};
use percent_encoding::percent_decode_str;
use url::form_urlencoded;

use crate::domain::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

pub fn parse(input: &str) -> Result<ProxyNode, ParseError> {
    let encoded = input
        .strip_prefix("ssr://")
        .ok_or(ParseError::MalformedUrl)?;
    let decoded = decode_base64(encoded).ok_or(ParseError::InvalidCredentials)?;
    let decoded = String::from_utf8(decoded).map_err(|_| ParseError::InvalidCredentials)?;
    let (endpoint, query) = decoded.split_once("/?").unwrap_or((&decoded, ""));
    let (server, rest) = if let Some(bracketed) = endpoint.strip_prefix('[') {
        let (host, rest) = bracketed.split_once("]:").ok_or(ParseError::MalformedUrl)?;
        (host.to_owned(), rest)
    } else {
        let (host, rest) = endpoint.split_once(':').ok_or(ParseError::MalformedUrl)?;
        (host.to_owned(), rest)
    };
    let mut fields = rest.splitn(5, ':');
    let port = fields
        .next()
        .ok_or(ParseError::MissingServerOrPort)?
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidPort)?;
    let protocol = fields
        .next()
        .filter(|v| !v.is_empty())
        .ok_or(ParseError::InvalidCredentials)?;
    let method = fields
        .next()
        .filter(|v| !v.is_empty())
        .ok_or(ParseError::InvalidCredentials)?;
    let obfs = fields
        .next()
        .filter(|v| !v.is_empty())
        .ok_or(ParseError::InvalidCredentials)?;
    let password_encoded = fields
        .next()
        .ok_or(ParseError::InvalidCredentials)?
        .trim_end_matches('/');
    if server.is_empty() || port == 0 {
        return Err(ParseError::MissingServerOrPort);
    }
    let password = decode_base64(password_encoded).ok_or(ParseError::InvalidCredentials)?;
    let password = String::from_utf8(password).map_err(|_| ParseError::InvalidCredentials)?;
    if password.is_empty() {
        return Err(ParseError::InvalidCredentials);
    }

    let mut entries = Vec::new();
    let mut options = BTreeMap::new();
    let mut name = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let key = match key.as_ref() {
            "obfsparam" => "obfs-param",
            "protoparam" => "protocol-param",
            other => other,
        }
        .to_owned();
        let value = match key.as_str() {
            "remarks" | "obfs-param" | "protocol-param" | "group" => decode_base64(&value)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .or_else(|| {
                    percent_decode_str(&value)
                        .decode_utf8()
                        .ok()
                        .map(|v| v.into_owned())
                })
                .unwrap_or_else(|| value.into_owned()),
            _ => value.into_owned(),
        };
        if key == "remarks" {
            name = Some(value.clone()).filter(|v| !v.is_empty());
        }
        if key != "remarks" && key != "group" {
            options.insert(key.clone(), value.clone());
            entries.push(OptionEntry {
                key,
                value: serde_json::Value::String(value),
            });
        }
    }
    options.insert("protocol".into(), protocol.into());
    options.insert("obfs".into(), obfs.into());
    entries.push(OptionEntry {
        key: "protocol".into(),
        value: protocol.into(),
    });
    entries.push(OptionEntry {
        key: "obfs".into(),
        value: obfs.into(),
    });

    Ok(ProxyNode::new(
        Protocol::ShadowsocksR,
        server.to_ascii_lowercase(),
        port,
        name,
        Some(SecretString::new(method)),
        Some(SecretString::new(password)),
        options,
        SecretString::new(input),
    )
    .with_option_entries(entries))
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(input.trim()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssr_uri_with_encoded_password_and_parameters() {
        let password = general_purpose::STANDARD_NO_PAD.encode("fixture-password");
        let params = form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "remarks",
                &general_purpose::STANDARD_NO_PAD.encode("SSR fixture"),
            )
            .append_pair(
                "obfsparam",
                &general_purpose::STANDARD_NO_PAD.encode("front.example"),
            )
            .finish();
        let payload = format!("ssr.example:8388:origin: aes-128-ctr:plain:{password}/?{params}")
            .replace(": ", ":");
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(node.protocol, Protocol::ShadowsocksR);
        assert_eq!(node.server, "ssr.example");
        assert_eq!(node.port, 8388);
        assert_eq!(node.name.as_deref(), Some("SSR fixture"));
        assert_eq!(node.identity.as_ref().unwrap().expose(), "aes-128-ctr");
        assert_eq!(node.secret.as_ref().unwrap().expose(), "fixture-password");
        assert_eq!(node.option("obfs-param").unwrap(), "front.example");
    }
}
