#![no_main]

use laravel_rust_jwt_auth_core::{CoreConfig, DecodeMode, FixedClock, Payload, PayloadValidator};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(claims) = serde_json::from_slice(data) {
        let payload = Payload::new(claims);
        let mut config = CoreConfig::default();
        config.leeway = 30;
        let clock = FixedClock::new(1_700_000_000);
        let validator = PayloadValidator::new(&config, &clock);
        let _ = validator.validate(&payload, DecodeMode::Standard);
        let _ = validator.validate(&payload, DecodeMode::Refresh);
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
