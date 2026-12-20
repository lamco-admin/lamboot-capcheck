#![no_main]
//! The TOML the tool reads: its config file, and the quirk entries. The first
//! byte picks which, so one corpus covers both.

use lamboot_capcheck::{config::Config, quirks::schema::Quirk};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    if which & 1 == 0 {
        if let Ok(config) = toml::from_str::<Config>(text) {
            let _ = toml::to_string(&config);
        }
    } else if let Ok(quirk) = toml::from_str::<Quirk>(text) {
        let _ = toml::to_string(&quirk);
        let _ = format!("{quirk:?}");
    }
});
