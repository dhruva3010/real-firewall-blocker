//! The set of filters appwall installs, described without any Windows types
//! so the logic can be unit tested on any platform.
//!
//! WFP evaluates the filters inside one sublayer from the highest weight to
//! the lowest, and the first one that matches decides. appwall's sublayer
//! has the highest possible weight, so its decision is made before Windows
//! Firewall or any other software looks at the traffic.
//!
//! Per layer (outbound connect and inbound accept, IPv4 and IPv6):
//!   weight 15  permit  loopback traffic (127.0.0.1 / ::1, stays on the PC)
//!   weight 14  permit  IPv6 neighbor discovery (IPv6 layers only)
//!   weight 10  permit  each allowed program
//!   weight  0  block   everything else (a "hard" block nothing can override)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    RecvAcceptV4,
    RecvAcceptV6,
}

pub const ALL_LAYERS: [Layer; 4] = [
    Layer::ConnectV4,
    Layer::ConnectV6,
    Layer::RecvAcceptV4,
    Layer::RecvAcceptV6,
];

impl Layer {
    pub fn is_v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::RecvAcceptV6)
    }

    pub fn direction(self) -> &'static str {
        match self {
            Layer::ConnectV4 | Layer::ConnectV6 => "out",
            Layer::RecvAcceptV4 | Layer::RecvAcceptV6 => "in",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// The program, as the opaque app ID that WFP derives from its path.
    AppId(Vec<u8>),
    /// Traffic that never leaves the PC.
    Loopback,
    /// ICMPv6 types 133 to 137: router and neighbor discovery. IPv6 cannot
    /// work on a network without these.
    Icmpv6NeighborDiscovery,
}

pub const ICMPV6_PROTOCOL: u8 = 58;
pub const ND_TYPE_FIRST: u16 = 133;
pub const ND_TYPE_LAST: u16 = 137;

pub const WEIGHT_LOOPBACK: u8 = 15;
pub const WEIGHT_NEIGHBOR_DISCOVERY: u8 = 14;
pub const WEIGHT_APP: u8 = 10;
pub const WEIGHT_BLOCK: u8 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub name: String,
    pub layer: Layer,
    pub action: Action,
    pub weight: u8,
    /// All conditions must match. Empty means "matches everything".
    pub conditions: Vec<Condition>,
}

/// An allowed program: (display path, WFP app ID).
pub type App = (String, Vec<u8>);

/// Builds the full filter set for the given allowed programs.
pub fn build(apps: &[App]) -> Vec<FilterSpec> {
    let mut out = Vec::new();
    for layer in ALL_LAYERS {
        out.push(FilterSpec {
            name: "appwall: allow loopback".into(),
            layer,
            action: Action::Permit,
            weight: WEIGHT_LOOPBACK,
            conditions: vec![Condition::Loopback],
        });
        if layer.is_v6() {
            out.push(FilterSpec {
                name: "appwall: allow IPv6 neighbor discovery".into(),
                layer,
                action: Action::Permit,
                weight: WEIGHT_NEIGHBOR_DISCOVERY,
                conditions: vec![Condition::Icmpv6NeighborDiscovery],
            });
        }
        for (path, app_id) in apps {
            out.push(FilterSpec {
                name: format!("appwall: allow {path}"),
                layer,
                action: Action::Permit,
                weight: WEIGHT_APP,
                conditions: vec![Condition::AppId(app_id.clone())],
            });
        }
        out.push(FilterSpec {
            name: "appwall: block everything else".into(),
            layer,
            action: Action::Block,
            weight: WEIGHT_BLOCK,
            conditions: vec![],
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps() -> Vec<(String, Vec<u8>)> {
        vec![("a.exe".into(), vec![1, 2]), ("b.exe".into(), vec![3])]
    }

    #[test]
    fn every_layer_has_exactly_one_unconditional_block_at_the_lowest_weight() {
        let rules = build(&apps());
        for layer in ALL_LAYERS {
            let blocks: Vec<_> = rules
                .iter()
                .filter(|r| r.layer == layer && r.action == Action::Block)
                .collect();
            assert_eq!(blocks.len(), 1, "{layer:?}");
            assert!(blocks[0].conditions.is_empty());
            let min_weight = rules
                .iter()
                .filter(|r| r.layer == layer)
                .map(|r| r.weight)
                .min();
            assert_eq!(Some(blocks[0].weight), min_weight);
            // Every permit outranks the block.
            assert!(rules
                .iter()
                .filter(|r| r.layer == layer && r.action == Action::Permit)
                .all(|r| r.weight > blocks[0].weight && !r.conditions.is_empty()));
        }
    }

    #[test]
    fn each_app_is_permitted_on_every_layer() {
        let rules = build(&apps());
        for (_, id) in apps() {
            for layer in ALL_LAYERS {
                assert_eq!(
                    rules
                        .iter()
                        .filter(|r| r.layer == layer
                            && r.action == Action::Permit
                            && r.conditions == vec![Condition::AppId(id.clone())])
                        .count(),
                    1
                );
            }
        }
    }

    #[test]
    fn neighbor_discovery_only_on_ipv6() {
        let rules = build(&[]);
        for r in &rules {
            if r.conditions.contains(&Condition::Icmpv6NeighborDiscovery) {
                assert!(r.layer.is_v6());
            }
        }
        assert_eq!(
            rules
                .iter()
                .filter(|r| r.conditions.contains(&Condition::Icmpv6NeighborDiscovery))
                .count(),
            2
        );
    }

    #[test]
    fn no_apps_still_blocks_everything() {
        let rules = build(&[]);
        // loopback x4, neighbor discovery x2, block x4
        assert_eq!(rules.len(), 10);
        assert_eq!(
            rules.iter().filter(|r| r.action == Action::Block).count(),
            4
        );
    }

    #[test]
    fn weights_fit_wfp_range() {
        // FWP_UINT8 weights must be 0..=15.
        for r in build(&apps()) {
            assert!(r.weight <= 15);
        }
    }
}
