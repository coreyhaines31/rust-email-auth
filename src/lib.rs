//! Checks a domain's SPF, DMARC and DKIM DNS records.

pub mod dns;
pub mod resolver;
pub mod checks;
pub mod fixture;
pub mod render;
pub mod cli;
