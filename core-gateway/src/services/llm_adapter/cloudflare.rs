// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

use super::LlmAdapter;

pub struct CloudflareAdapter;

impl LlmAdapter for CloudflareAdapter {
    fn provider_name(&self) -> &str {
        "cloudflare"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflare_provider_name() {
        assert_eq!(CloudflareAdapter.provider_name(), "cloudflare");
    }
}
