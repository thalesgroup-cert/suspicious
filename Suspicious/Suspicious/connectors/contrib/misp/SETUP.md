## What it needs

A MISP server. Finished cases are pushed to it as events.

## Get it

It is not part of the Suspicious stack. Use your organisation's MISP, or run one with the MISP project's Docker images on a network the app can reach.

## Settings

The two servers have different jobs.

- First server (primary), required: the working record. Every finished case, Safe ones included, gets its own event, visible to your organisation only.
- Second server (secondary), optional: the sharing feed. Only Suspicious and Dangerous cases, copied into one event per month that is set to **all communities**. Suspicious does not publish it; once someone does, MISP can sync it to anyone it is linked with.

Their fields:

- instances.primary.url and api_key: your MISP address and an authentication key of a user that may add events.
- instances.primary.ssl_verify: keep on. Turn off only for a test server with a self-signed certificate.
- instances.secondary.*: the second server. Leave its url empty to skip it. Test connection does not check it.

## Check it

Press Test connection, then finalise a test case and look for the event in MISP.

403 means the key is wrong. Test connection does not check that the user may add events; a finished case does. This connector is on by default: turn it off if you have no MISP.
