// SPDX-License-Identifier: MIT
use mhgu_cloud::{convert, save, zip};
use std::{fs, path::PathBuf};

fn main() {
    for arg in std::env::args_os().skip(1) {
        let dir = PathBuf::from(arg);
        let xx = save::read_xx(&dir.join("xx")).unwrap();
        let gu = save::read_gu(&dir.join("gu")).unwrap();
        for (file, expected) in [("xx.zip", &xx), ("gu.zip", &gu)] {
            let raw = fs::read(dir.join(file)).unwrap();
            assert!(zip::extract_system(&raw, expected.len()).unwrap() == *expected);
        }
        let to_gu = convert::xx_to_gu(&xx, &gu).unwrap();
        let to_xx = convert::gu_to_xx(&gu, &xx).unwrap();
        assert!(convert::gu_to_xx(&to_gu, &xx).unwrap() == xx);
        fs::write(dir.join("rust-gu"), to_gu).unwrap();
        fs::write(dir.join("rust-xx"), to_xx).unwrap();
    }
}
