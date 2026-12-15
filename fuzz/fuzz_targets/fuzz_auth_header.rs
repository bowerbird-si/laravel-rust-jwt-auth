#![no_main]

use laravel_rust_jwt_auth_core::{AuthHeaders, ParserChain, TokenSource};
use libfuzzer_sys::fuzz_target;

struct Header<'a>(&'a str);

impl TokenSource for Header<'_> {
    fn header(&self, _: &str) -> Option<&str> {
        Some(self.0)
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = std::str::from_utf8(data) {
        let mut parsers = ParserChain::default();
        parsers.set_chain(vec![Box::new(AuthHeaders::default())]);
        let _ = parsers.parse_token(&Header(value));
    }
});
