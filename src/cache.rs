//! TTL cache keyed by (lowercased name, qtype).
//!
//! Time is always injected by the caller as whole seconds (`now`), so tests
//! advance the clock instead of sleeping.

use crate::wire::{Message, Record, RCODE_NXDOMAIN, TYPE_CNAME, TYPE_SOA};
use std::collections::HashMap;

const DEFAULT_NEGATIVE_TTL: u32 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cached {
    Answer(Record),
    Negative { rcode: u8 },
}

#[derive(Debug)]
struct Entry {
    value: Cached,
    expires_at: u64,
}

#[derive(Debug, Default)]
pub struct Cache {
    entries: HashMap<(String, u16), Entry>,
}

fn key(name: &str, qtype: u16) -> (String, u16) {
    (name.trim_end_matches('.').to_ascii_lowercase(), qtype)
}

impl Cache {
    pub fn new() -> Cache {
        Cache::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(&mut self, record: &Record, now: u64) {
        let key = key(&record.name, record.rtype);
        self.insert_entry(key, Cached::Answer(record.clone()), record.ttl, now);
    }

    pub fn insert_negative(&mut self, name: &str, qtype: u16, rcode: u8, ttl: u32, now: u64) {
        self.insert_entry(key(name, qtype), Cached::Negative { rcode }, ttl, now);
    }

    fn insert_entry(&mut self, key: (String, u16), value: Cached, ttl: u32, now: u64) {
        if ttl == 0 {
            self.entries.remove(&key);
            return;
        }
        self.entries.insert(
            key,
            Entry {
                value,
                expires_at: now.saturating_add(ttl as u64),
            },
        );
    }

    /// Lookup; an entry stays valid through its final TTL second and is
    /// dropped once `now` moves strictly past `expires_at`.
    pub fn get(&mut self, name: &str, qtype: u16, now: u64) -> Option<Cached> {
        let key = key(name, qtype);
        let expired = self
            .entries
            .get(&key)
            .map(|e| e.expires_at < now)
            .unwrap_or(false);
        if expired {
            self.entries.remove(&key);
        }
        self.entries.get(&key).map(|e| e.value.clone())
    }

    pub fn purge(&mut self, now: u64) {
        self.entries.retain(|_, e| e.expires_at >= now);
    }

    /// Cache a parsed response: first matching answer (or CNAME), or an
    /// NXDOMAIN negative entry bounded by the SOA TTL when present.
    pub fn store_response(&mut self, msg: &Message, name: &str, qtype: u16, now: u64) {
        if msg.header.rcode() == RCODE_NXDOMAIN {
            let ttl = msg
                .authority
                .iter()
                .find(|r| r.rtype == TYPE_SOA)
                .map(|r| r.ttl)
                .unwrap_or(DEFAULT_NEGATIVE_TTL);
            self.insert_negative(name, qtype, RCODE_NXDOMAIN, ttl, now);
        } else if let Some(rec) = msg
            .answers
            .iter()
            .find(|r| r.rtype == qtype || r.rtype == TYPE_CNAME)
        {
            let key = key(name, qtype);
            self.insert_entry(key, Cached::Answer(rec.clone()), rec.ttl, now);
        }
    }
}
