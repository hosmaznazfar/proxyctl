//! Shared typed option construction for Mihomo proxy conversion.
use crate::domain::OptionEntry;
use serde_yaml::Value;

pub(super) fn has_only_keys(value: &Value, allowed: &[&str]) -> bool {
    value.as_mapping().is_some_and(|mapping| {
        mapping
            .keys()
            .all(|key| key.as_str().is_some_and(|key| allowed.contains(&key)))
    })
}

pub(super) fn push_option(entries: &mut Vec<OptionEntry>, key: &str, value: &Value) {
    if let Ok(value) = serde_json::to_value(value) {
        entries.push(OptionEntry {
            key: key.into(),
            value,
        });
    }
}

pub(super) fn push_string_option(entries: &mut Vec<OptionEntry>, key: &str, value: Option<&Value>) {
    if let Some(value) = value {
        let value = match value {
            Value::String(_) => value.clone(),
            Value::Bool(value) => Value::String(value.to_string()),
            Value::Number(value) => Value::String(value.to_string()),
            _ => value.clone(),
        };
        push_option(entries, key, &value);
    }
}
