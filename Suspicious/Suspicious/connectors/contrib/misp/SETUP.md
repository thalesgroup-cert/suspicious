## What it needs

A MISP server. Finished cases are pushed to it as events.

## Get it

It is not part of the Suspicious stack. Use your organisation's MISP, or run one with the MISP project's Docker images on a network the app can reach.

## Settings

- instances.primary.url and api_key: your MISP address and an authentication key of a user that may add events.
- instances.primary.ssl_verify: keep on. Turn off only for a test server with a self-signed certificate.
- instances.secondary.*: optional second server for the monthly campaign events.

## Check it

Press Test connection, then finalise a test case and look for the event in MISP.

403 means the key is wrong. Test connection does not check that the user may add events; a finished case does. This connector is on by default: turn it off if you have no MISP.
