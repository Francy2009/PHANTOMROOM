//! Points Arti at the private Tor network of `scripts/tor-testnet.sh`.
//!
//! The description has one entry per line:
//!
//! ```text
//! authority <nickname> <v3 identity, hex>
//! fallback <RSA identity, hex> <ed25519 identity, base64> <address:port>
//! ```

use std::net::SocketAddr;

use arti_client::config::{dir, TorClientConfigBuilder};
use tor_llcrypto::pk::ed25519::Ed25519Identity;
use tor_llcrypto::pk::rsa::RsaIdentity;
use tor_proto::client::stream::ClientStreamCtrl;

/// Replaces the public directory authorities and fallbacks.
///
/// `None` when the description is malformed or incomplete.
pub(crate) fn apply(builder: &mut TorClientConfigBuilder, description: &str) -> Option<()> {
    let mut authorities = dir::AuthorityContacts::builder();
    authorities.set_v3idents(Vec::new());
    let mut fallbacks = Vec::new();
    let mut known = 0usize;
    for line in description.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            [] => {}
            ["authority", _nickname, v3ident] => {
                authorities.v3idents().push(RsaIdentity::from_hex(v3ident)?);
                known += 1;
            }
            ["fallback", rsa, ed25519, address] => {
                let mut fallback = dir::FallbackDir::builder();
                fallback
                    .rsa_identity(RsaIdentity::from_hex(rsa)?)
                    .ed_identity(Ed25519Identity::from_base64(ed25519)?)
                    .orports()
                    .push(address.parse::<SocketAddr>().ok()?);
                fallbacks.push(fallback);
            }
            _ => return None,
        }
    }
    if known == 0 || fallbacks.is_empty() {
        return None;
    }
    *builder.tor_network().authorities() = authorities;
    builder.tor_network().set_fallback_caches(fallbacks);
    // Every relay of the private network lives on 127.0.0.1.
    builder
        .path_rules()
        .ipv4_subnet_family_prefix(33)
        .ipv6_subnet_family_prefix(129);
    builder.address_filter().allow_local_addrs(true);
    Some(())
}

/// The circuit under `stream`: its name, which no other one has, and its relays
/// from the guard to the rendezvous point. The client knows no more than these:
/// the service adds its own on the far side.
pub(crate) fn circuit(stream: &arti_client::DataStream) -> (String, Vec<String>) {
    let Some(tunnel) = stream.client_stream_ctrl().and_then(|ctrl| ctrl.tunnel()) else {
        return Default::default();
    };
    let relays = tunnel
        .all_paths()
        .iter()
        .flat_map(|path| path.hops().iter())
        .filter(|hop| hop.as_chan_target().is_some())
        .map(ToString::to_string)
        .collect();
    (tunnel.unique_id().to_string(), relays)
}
