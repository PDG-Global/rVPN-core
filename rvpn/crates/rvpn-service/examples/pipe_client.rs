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

//! Dev client for `\\.\pipe\rvpn-service`: sends Ping and Status and
//! prints each reply. Run against `rvpn-service.exe --console`.
//! Connect is deliberately not sent — not because of any parsing issue
//! (it has been a struct variant since #55), but because a real Connect
//! would arm the kill switch on the dev machine. Its shape is
//! `{"Connect":{"server_ip":"203.0.113.7","server_port":443,"adapter_name":"<the wintun adapter's name>"}}`.

use std::fs::OpenOptions;
use std::io::{Read, Write};

fn exchange(pipe: &mut std::fs::File, request_json: &str) -> std::io::Result<String> {
    let payload = request_json.as_bytes();
    let len = (payload.len() as u32).to_le_bytes();
    pipe.write_all(&len)?;
    pipe.write_all(payload)?;
    pipe.flush()?;

    let mut len_buf = [0u8; 4];
    pipe.read_exact(&mut len_buf)?;
    let reply_len = u32::from_le_bytes(len_buf) as usize;
    let mut reply = vec![0u8; reply_len];
    pipe.read_exact(&mut reply)?;
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

fn main() -> std::io::Result<()> {
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\pipe\rvpn-service")?;
    for req in ["\"Ping\"", "\"Status\""] {
        let reply = exchange(&mut pipe, req)?;
        println!("{req} -> {reply}");
    }
    Ok(())
}
