# Burp Auth Tagger

Burp Suite extension that auto-tags authentication endpoints and flags missing CSRF protection in proxy traffic.

## What It Does

- **Auto-tags** requests to auth endpoints: `[LOGIN]`, `[RESET]`, `[TOKEN]`, `[ADMIN]`
- **Color-highlights** tagged requests in Proxy history for fast visual scanning
- **Flags `[NO-CSRF]`** on POST/PUT/DELETE requests missing CSRF tokens
- **Multilingual** — catches French auth patterns (`connexion`, `mot-de-passe`, `backoffice`)

## Install

1. Download [Jython standalone JAR](https://www.jython.org/download)
2. Burp Suite → Extender → Options → Python Environment → set Jython path
3. Extender → Extensions → Add → Type: Python → select `auth_tagger.py`

## Color Legend

| Color | Meaning |
|---|---|
| Red | Admin endpoint |
| Orange | Password reset |
| Yellow | Token/session |
| Cyan | Login/auth |
| Magenta | Missing CSRF token |

## Example Output

```
[ADMIN] GET https://target.com/admin/dashboard
[LOGIN] POST https://target.com/api/auth/login
[NO-CSRF] POST https://target.com/api/profile/update
[RESET] GET https://target.com/password/reset?token=abc
[TOKEN] POST https://target.com/oauth/token
```

## Patterns Detected

English: `login`, `sign-in`, `admin`, `dashboard`, `reset`, `forgot`, `token`, `jwt`, `session`

French: `connexion`, `connecter`, `mot-de-passe`, `backoffice`, `tableau-de-bord`, `reinitialiser`, `jeton`

## License

MIT — [BlessedOps](https://github.com/babakizo420)
