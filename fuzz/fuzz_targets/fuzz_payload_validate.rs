#![no_main]

use laravel_rust_jwt_auth_core::{CoreConfig, DecodeMode, FixedClock, Payload, PayloadValidator};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut config = CoreConfig::default();
    if let Ok(payload) = Payload::from_json_bytes(data, config.max_json_depth) {
        config.leeway = 30;
        let clock = FixedClock::new(1_700_000_000);
        let validator = PayloadValidator::new(&config, &clock);
        let _ = validator.validate(&payload, DecodeMode::Standard);
        let _ = validator.validate(&payload, DecodeMode::Refresh);
        let _ = validator.validate(&payload, DecodeMode::Revocation);
        let _ = (
            payload.iss(),
            payload.sub(),
            payload.jti(),
            payload.prv(),
            payload.aud(),
        );
        let _ = payload.matches(payload.claims());
        let _ = payload.matches_strict(payload.claims());
    }
});
