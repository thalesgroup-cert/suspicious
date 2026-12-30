## What it needs

A Cortex XSOAR server, version 6 or 8. One incident is opened for each finished case at or above a verdict.

## Get it

XSOAR is a commercial product from Palo Alto Networks. Use your organisation's instance.

## Settings

- url: the API base address. XSOAR 8 uses the `api-` host of your tenant.
- api_key: an XSOAR key that may create incidents.
- api_key_id: XSOAR 8 only. Leave empty for XSOAR 6.
- incident_type: for example `Phishing`. Empty uses XSOAR's default.
- min_verdict: the lowest verdict to push.
- ui_base_url: the address of this Suspicious, so incidents link back.

## Check it

Press Test connection, then finalise a test case at or above min_verdict and look for the incident. 401 or 403 means the key, or its ID on XSOAR 8, is wrong.
