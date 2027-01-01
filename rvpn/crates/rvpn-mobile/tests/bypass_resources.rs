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

use std::ffi::{CStr, CString};
use std::fs;
use std::path::PathBuf;

use rvpn_mobile::ios_tun_ffi::{
    rvpn_free_string, rvpn_get_bypass_domains_for_countries, rvpn_get_bypass_ips_for_countries,
};

fn country_codes() -> CString {
    CString::new("[\"CN\"]").unwrap()
}

fn temp_file(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "rvpn-mobile-bypass-{}-{}",
        std::process::id(),
        name
    ));
    fs::write(&path, contents).unwrap();
    path
}

fn path_string(path: &PathBuf) -> CString {
    CString::new(path.to_string_lossy().as_bytes()).unwrap()
}

#[test]
fn valid_country_files_return_data() {
    let codes = country_codes();
    let ip_path = temp_file("ips.json", "{\"CN\":[\"1.0.0.0/24\"]}");
    let ip_path_string = path_string(&ip_path);
    let ip_result =
        unsafe { rvpn_get_bypass_ips_for_countries(codes.as_ptr(), ip_path_string.as_ptr()) };
    assert!(!ip_result.is_null());
    let ip_json = unsafe { CStr::from_ptr(ip_result) }.to_str().unwrap();
    assert_eq!(ip_json, "[\"1.0.0.0/24\"]");
    unsafe { rvpn_free_string(ip_result) };

    let domain_path = temp_file("domains.json", "{\"CN\":[\"baidu.com\"]}");
    let domain_path_string = path_string(&domain_path);
    let domain_result = unsafe {
        rvpn_get_bypass_domains_for_countries(codes.as_ptr(), domain_path_string.as_ptr())
    };
    assert!(!domain_result.is_null());
    let domain_json = unsafe { CStr::from_ptr(domain_result) }.to_str().unwrap();
    assert_eq!(domain_json, "[\"baidu.com\"]");
    unsafe { rvpn_free_string(domain_result) };

    let _ = fs::remove_file(ip_path);
    let _ = fs::remove_file(domain_path);
}

#[test]
fn corrupt_country_files_return_null() {
    let codes = country_codes();
    let path = temp_file("corrupt.json", "   Compiling rvpn-split-tunnel\n{}");
    let path_string = path_string(&path);
    let ip_result =
        unsafe { rvpn_get_bypass_ips_for_countries(codes.as_ptr(), path_string.as_ptr()) };
    assert!(ip_result.is_null());
    let domain_result =
        unsafe { rvpn_get_bypass_domains_for_countries(codes.as_ptr(), path_string.as_ptr()) };
    assert!(domain_result.is_null());
    let _ = fs::remove_file(path);
}

#[test]
fn missing_country_files_return_null() {
    let codes = country_codes();
    let path = std::env::temp_dir().join(format!(
        "rvpn-mobile-bypass-missing-{}-does-not-exist.json",
        std::process::id()
    ));
    let _ = fs::remove_file(&path);
    let path_string = path_string(&path);
    let ip_result =
        unsafe { rvpn_get_bypass_ips_for_countries(codes.as_ptr(), path_string.as_ptr()) };
    assert!(ip_result.is_null());
    let domain_result =
        unsafe { rvpn_get_bypass_domains_for_countries(codes.as_ptr(), path_string.as_ptr()) };
    assert!(domain_result.is_null());
}
