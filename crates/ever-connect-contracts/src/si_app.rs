//! An installation may request one delegation for an already mapped person.

use serde::{Deserialize, Serialize};
use std::fmt;

/// The product server resolves this reference from the authenticated session.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum SiAppPerson {
    /// A membership on this tenant link.
    Local {
        /// The product's stable local membership reference.
        member_id: String,
    },
    /// A previously mapped Ever ID identity.
    EverId {
        /// The verified issuer.
        iss: String,
        /// The verified subject.
        sub: String,
    },
}

/// A bearer token intended only for the configured SI audience. Keep it server-side.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiAppToken {
    /// Compact signed token.
    pub token: String,
    /// Exact approved SI base address.
    pub api_url: String,
    /// Unix time in seconds.
    pub expires_at: i64,
}

impl fmt::Debug for SiAppToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiAppToken")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
