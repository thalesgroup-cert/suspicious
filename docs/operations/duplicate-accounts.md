# Duplicate accounts

One person can end up with two accounts: the single sign-on one (username is the employee id, address on the directory's domain, for example `tom.mehan@au.meridiangroup.com`) and one the feeder created from the address on the mail itself (`Tom.Mehan@meridiangroup.com.au`). Each gets its own cases and statistics.

## Prevent new ones

Map each alias domain to the canonical one in `settings.json`:

```json
"email": { "domain_aliases": { "meridiangroup.com.au": "au.meridiangroup.com" } }
```

Matching is on the whole domain, case-insensitive. Every place that looks a person up by address (SSO login, feeder, MinIO submissions, directory search) uses the canonical address, so an alias address finds the existing account. The directory search uses it too, which also means SSO accounts now get their directory details. Several domains can be listed; leave the map empty to change nothing.

## Merge existing ones

```bash
python manage.py merge_duplicate_users --check-directory --report dry.json   # lists, changes nothing
python manage.py merge_duplicate_users --apply --check-directory --report applied.json
```

`--identity <address>` limits it to one person, `--limit N` to N pairs. Each pair runs in one transaction. The canonical account is the single-sign-on one (the one whose username is not an address).

| Step | What happens |
|---|---|
| Relations | cases and every other row pointing at the extra account move to the canonical one |
| Statistics | monthly counters are summed per month |
| Profile | blanks on the canonical profile are filled; a differing value is kept and reported as dropped |
| Groups | non-reserved groups are added; reserved role groups (`Admin`, `CERT`, `CISO`, `Champions`, `BlocklistReader`) and direct permissions are listed, never copied |
| Extra account | deactivated, username and address kept; its API tokens stay on it and stop working |

Left alone and reported: a person with three or more active accounts, an inactive account, and a pair where the extra account is privileged. With `--check-directory`, a pair whose directory uid differs from the canonical account's id is skipped; if the directory cannot be searched the pair is reported as not checked. No schema change is involved. Running the command again finds nothing new.
