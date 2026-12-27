//! Fixture DNS: [`Zone`] answers TXT lookups from memory, so the checks run without a network.
//! The tests use it, and it is public so integration tests and other callers can too.

use std::collections::HashMap;

use crate::resolver::{LookupError, Txt, TxtAnswer};

/// TXT records by name, and names whose lookup fails. Names missing from both are NXDOMAIN.
#[derive(Debug, Clone, Default)]
pub struct Zone {
    pub records: HashMap<String, Vec<String>>,
    pub failures: HashMap<String, String>,
}

impl Zone {
    /// An empty zone: every name is NXDOMAIN.
    pub fn new() -> Self {
        Self::default()
    }

    /// The zone with `txt` added to the records at `name`.
    pub fn with(mut self, name: &str, txt: &str) -> Self {
        self.records.entry(name.to_string()).or_default().push(txt.to_string());
        self
    }

    /// The zone with `name` existing but holding no TXT records (NOERROR, no data).
    pub fn with_empty(mut self, name: &str) -> Self {
        self.records.insert(name.to_string(), Vec::new());
        self
    }

    /// The zone with every lookup of `name` failing for `reason`.
    pub fn with_failure(mut self, name: &str, reason: &str) -> Self {
        self.failures.insert(name.to_string(), reason.to_string());
        self
    }
}

impl Txt for Zone {
    fn lookup(&self, name: &str) -> Result<TxtAnswer, LookupError> {
        if let Some(reason) = self.failures.get(name) {
            return Err(LookupError { name: name.to_string(), reason: reason.clone() });
        }
        Ok(match self.records.get(name) {
            Some(records) => TxtAnswer { records: records.clone(), nxdomain: false },
            None => TxtAnswer { records: Vec::new(), nxdomain: true },
        })
    }
}
