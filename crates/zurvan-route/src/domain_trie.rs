use std::collections::HashMap;

#[derive(Debug, Default)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    exact_match: bool,
    suffix_match: bool,
}

#[derive(Debug, Default)]
pub struct DomainTrie {
    root: TrieNode,
}

impl DomainTrie {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_exact(&mut self, domain: &str) {
        self.insert(domain, false);
    }

    pub fn insert_suffix(&mut self, suffix: &str) {
        self.insert(suffix, true);
    }

    fn insert(&mut self, raw: &str, is_suffix: bool) {
        let clean = raw
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for label in clean.rsplit('.') {
            node = node.children.entry(label.to_owned()).or_default();
        }
        if is_suffix {
            node.suffix_match = true;
        } else {
            node.exact_match = true;
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        let clean = domain.trim_end_matches('.');
        let mut stack_buf = [0_u8; 256];
        let normalized: std::borrow::Cow<'_, str> = if clean.len() <= stack_buf.len() {
            for (dst, &src) in stack_buf.iter_mut().zip(clean.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            std::borrow::Cow::Borrowed(
                std::str::from_utf8(&stack_buf[..clean.len()]).unwrap_or(clean),
            )
        } else {
            std::borrow::Cow::Owned(clean.to_ascii_lowercase())
        };

        let mut node = &self.root;
        for label in normalized.as_ref().rsplit('.') {
            if node.suffix_match {
                return true;
            }
            let Some(next) = node.children.get(label) else {
                return false;
            };
            node = next;
        }
        node.exact_match || node.suffix_match
    }
}
