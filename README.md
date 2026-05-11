# vuln-4d-app

> ⚠️ **FOR SECURITY TESTING ONLY** — This repository contains **intentional vulnerabilities** for evaluating AppSec tools. Do NOT deploy to production.

## About 4D

[4D](https://developer.4d.com) (also known as 4th Dimension) is a proprietary rapid application development platform commonly used in enterprise, healthcare, and government applications. Web applications are built using:

- **Database Methods** — special methods triggered by server events (`On Web Connection`, `On Web Authentication`)
- **Project Methods** — called via `/4DACTION/MethodName` URLs
- **4D Template Tags** — server-side tags like `<!--#4DTEXT-->` and `<!--#4DHTML-->` embedded in `.shtml` files
- **ORDA** (Object Relational Data Access) — modern ORM layer
- **LAUNCH EXTERNAL PROCESS** — shell command execution
- **EXECUTE FORMULA** — dynamic code evaluation (equivalent to `eval()`)

## Vulnerabilities Included

| File | Vulnerability | CWE |
|------|--------------|-----|
| On Web Connection.4dm | No authentication before routing admin actions | CWE-306 |
| On Web Connection.4dm | Raw URL reflected in WEB SEND TEXT (XSS) | CWE-79 |
| On Web Connection.4dm | Hardcoded admin credentials | CWE-798 |
| On Web Authentication.4dm | Hardcoded backdoor master password | CWE-798 |
| On Web Authentication.4dm | SQL/query injection via string concatenation | CWE-89 |
| On Web Authentication.4dm | Credentials logged to web log file | CWE-532 |
| On Web Authentication.4dm | Empty password allowed for legacy accounts | CWE-287 |
| SEARCH_USERS_Handler.4dm | Query injection via QUERY + Formula() | CWE-89 |
| SEARCH_USERS_Handler.4dm | Reflected XSS in search results | CWE-79 |
| SEARCH_USERS_Handler.4dm | Password hash & credit card exposed in output | CWE-200 |
| SEARCH_USERS_Handler.4dm | No access control on record retrieval | CWE-285 |
| VULN_Handlers_1.4dm | MD5 password hashing | CWE-327 |
| VULN_Handlers_1.4dm | Predictable session token (Milliseconds) | CWE-338 |
| VULN_Handlers_1.4dm | No rate limiting on login (brute-force) | CWE-307 |
| VULN_Handlers_1.4dm | Missing Secure/HttpOnly cookie flags | CWE-614 |
| VULN_Handlers_1.4dm | Path traversal in GET_FILE handler | CWE-22 |
| VULN_Handlers_1.4dm | Serves 4D source files via path traversal | CWE-538 |
| VULN_Handlers_1.4dm | Server path in error message | CWE-209 |
| VULN_Handlers_1.4dm | Command injection via LAUNCH EXTERNAL PROCESS | CWE-78 |
| VULN_Handlers_1.4dm | No auth on ADMIN_DELETE endpoint | CWE-306 |
| VULN_Handlers_1.4dm | Insecure direct object reference on delete | CWE-639 |
| VULN_Handlers_2.4dm | Command injection in PING via shell | CWE-78 |
| VULN_Handlers_2.4dm | Arbitrary code via EXECUTE FORMULA (eval) | CWE-94 |
| VULN_Handlers_2.4dm | Insecure deserialization of JSON config | CWE-502 |
| VULN_Handlers_2.4dm | Global settings overwritten from user input | CWE-915 |
| VULN_Handlers_2.4dm | Hardcoded AWS/Stripe/API keys | CWE-798 |
| VULN_Handlers_2.4dm | Hardcoded encryption key | CWE-321 |
| VULN_Handlers_2.4dm | Base64 used as encryption | CWE-311 |
| VULN_Handlers_2.4dm | Weak XOR cipher | CWE-327 |
| WebFolder/index.shtml | Stored XSS via `<!--#4DHTML-->` tag | CWE-79 |
| WebFolder/index.shtml | Reflected XSS via innerHTML + URL param | CWE-79 |
| WebFolder/index.shtml | `eval()` on URL parameter in JavaScript | CWE-95 |
| WebFolder/index.shtml | CSRF — no tokens on any forms | CWE-352 |
| WebFolder/index.shtml | Open redirect via return_url | CWE-601 |
| WebFolder/index.shtml | Secrets & session token in HTML source | CWE-615 |
| WebFolder/index.shtml | Hardcoded AWS key/secret in JavaScript | CWE-798 |
| Resources/app_config.ini | All secrets committed to VCS | CWE-798 |
| Resources/app_config.ini | Debug mode enabled in production | CWE-94 |
| Resources/app_config.ini | REST API fully exposed | CWE-284 |

## 4D-Specific Vulnerability Patterns

These are particularly relevant to 4D and may be missed by generic scanners:

| Pattern | Risk |
|---------|------|
| `EXECUTE FORMULA($userInput)` | Equivalent to `eval()` — arbitrary 4D code execution |
| `QUERY([Table]; Formula($string))` | Query injection if `$string` contains user data |
| `LAUNCH EXTERNAL PROCESS($cmd)` | Command injection if `$cmd` includes user input |
| `<!--#4DHTML $var-->` | Stored/reflected XSS — outputs raw unescaped HTML |
| `WEB SEND TEXT($userInput)` | XSS if user input is included without escaping |
| `On Web Authentication` returning `True` unconditionally | Authentication bypass |
| `Generate digest($pass; MD5 digest)` | Weak password hashing |

## Project Structure

```
vuln-4d-app/
├── Project/
│   └── Sources/
│       ├── DatabaseMethods/
│       │   ├── On Web Connection.4dm      ← HTTP request router
│       │   └── On Web Authentication.4dm  ← Auth handler
│       └── Methods/
│           ├── SEARCH_USERS_Handler.4dm   ← SQLi, XSS, data exposure
│           ├── VULN_Handlers_1.4dm        ← Path traversal, cmd injection
│           └── VULN_Handlers_2.4dm        ← EXECUTE FORMULA, crypto flaws
├── WebFolder/
│   └── index.shtml                        ← XSS, CSRF, open redirect
└── Resources/
    └── app_config.ini                     ← Hardcoded secrets
```
