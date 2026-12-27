//! Checks a domain's SPF, DMARC and DKIM DNS records.

pub mod checks;
pub mod cli;
pub mod dns;
pub mod fixture;
pub mod render;
pub mod resolver;
