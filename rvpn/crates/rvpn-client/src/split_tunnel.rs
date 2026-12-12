// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of rVPN.
//
// rVPN is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// rVPN is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with rVPN.  If not, see <https://www.gnu.org/licenses/>.

//! Re-export from rvpn-split-tunnel for backwards compatibility.
#![allow(unused_imports)]
pub use rvpn_split_tunnel::{
    RoutingDecision, SplitTunnel, SplitTunnelConfig, get_country_domains, get_country_ips,
    is_ad_domain, is_china_domain, matches_ad_domain, matches_china_domain,
    matches_force_tunnel_domain,
};
