#!/usr/bin/env bash
# Import an existing feeder config.json into the backend, once. Does nothing without the file.
#   usage: import-feeder-config.sh CONFIG.json compose-command...
# The certificate paths in the file are the feeder container's, so their content is added there first.
set -euo pipefail
config="$1"; shift
[ -f "$config" ] || exit 0
"$@" run --rm --no-deps -T feeder python3 inline_certificates.py <"$config" |
    "$@" run --rm --no-deps -T suspicious python manage.py import_feeder_config
