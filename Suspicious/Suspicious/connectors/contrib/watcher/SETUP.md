## What it needs

A Watcher server. Its monitored and legitimate domains are copied into Suspicious every five minutes.

## Get it

It is not part of the Suspicious stack. Run Watcher (Thales CERT) with its own Docker instructions, on a network the app can reach.

## Settings

- url: Watcher's address.
- api_key: an API token of a Watcher user.
- verify_ssl: keep on except for a test server.
- timeout: seconds to wait for one request.

## Check it

Press Test connection, then wait five minutes and check the domain lists. 401 means the token is wrong or has expired.
