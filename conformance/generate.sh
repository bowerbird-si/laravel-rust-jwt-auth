#!/usr/bin/env sh
# Regenerates conformance/fixtures from php-open-source-saver/jwt-auth itself. Run through `scripts/kit parity
# regenerate`, which uses the PHP image pinned in parity.toml.
set -eu
cd "$(dirname "$0")/php"
composer install --no-interaction --no-progress --quiet
php generate.php
