//! YAML merge expansion and scalar-alias conflict checks.
use serde_yaml::Value;

use super::limits::MAX_YAML_DEPTH;

pub(super) fn expand_yaml_merges(
    value: &Value,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Option<Value> {
    if depth > MAX_YAML_DEPTH || *remaining_nodes == 0 {
        return None;
    }
    *remaining_nodes -= 1;
    match value {
        Value::Mapping(mapping) => {
            let merge_key = Value::String("<<".into());
            let mut expanded = serde_yaml::Mapping::new();
            if let Some(merge) = mapping.get(&merge_key) {
                let sources: Vec<&Value> = match merge {
                    Value::Mapping(_) => vec![merge],
                    Value::Sequence(items) => items.iter().collect(),
                    _ => return None,
                };
                for source in sources {
                    let source = expand_yaml_merges(source, depth + 1, remaining_nodes)?;
                    let source = source.as_mapping()?;
                    for (key, value) in source {
                        if !expanded.contains_key(key) {
                            expanded.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
            for (key, value) in mapping {
                if key == &merge_key {
                    continue;
                }
                expanded.insert(
                    key.clone(),
                    expand_yaml_merges(value, depth + 1, remaining_nodes)?,
                );
            }
            Some(Value::Mapping(expanded))
        }
        Value::Sequence(items) => Some(Value::Sequence(
            items
                .iter()
                .map(|item| expand_yaml_merges(item, depth + 1, remaining_nodes))
                .collect::<Option<Vec<_>>>()?,
        )),
        _ => Some(value.clone()),
    }
}

pub(super) fn values_conflict(left: Option<&Value>, right: Option<&Value>) -> bool {
    matches!((left, right), (Some(left), Some(right)) if left != right)
}
