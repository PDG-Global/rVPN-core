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

use std::collections::HashMap;

fn main() {
    let mut map: HashMap<&str, &[&str]> = HashMap::new();
    map.insert("CN", rvpn_split_tunnel::builtin_domains::get_country_domains("CN").unwrap_or(&[]));
    map.insert("HK", rvpn_split_tunnel::builtin_domains::get_country_domains("HK").unwrap_or(&[]));
    map.insert("SG", rvpn_split_tunnel::builtin_domains::get_country_domains("SG").unwrap_or(&[]));
    map.insert("JP", rvpn_split_tunnel::builtin_domains::get_country_domains("JP").unwrap_or(&[]));
    map.insert("KR", rvpn_split_tunnel::builtin_domains::get_country_domains("KR").unwrap_or(&[]));
    map.insert("TW", rvpn_split_tunnel::builtin_domains::get_country_domains("TW").unwrap_or(&[]));

    let json_map: HashMap<&str, Vec<&str>> = map.into_iter()
        .map(|(k, v)| (k, v.to_vec()))
        .collect();

    println!("{}", serde_json::to_string_pretty(&json_map).unwrap());
}
