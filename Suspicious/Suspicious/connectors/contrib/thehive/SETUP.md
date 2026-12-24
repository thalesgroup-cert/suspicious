## What it needs

A TheHive 5 server. Suspicious creates alerts in it for challenged cases and phishing campaigns.

## Get it

It is not part of the Suspicious stack. Use your organisation's TheHive, or install one with StrangeBee's own Docker instructions, on a network the app can reach.

## Settings

- url: TheHive's address, such as `https://thehive.internal:9000`.
- api_key: in TheHive, create a user that may create alerts, then create its API key.
- certificate_path: only for a private certificate authority. Give the path of its bundle inside the app container.

## Check it

Press Test connection. 401 means a wrong key. A certificate error means certificate_path is needed. A missing permission is named in the result.
