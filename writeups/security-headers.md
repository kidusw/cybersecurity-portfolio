# Security headers: what each one actually defends against

*A write-up from building [WebGuard](../webguard/), a passive web security scanner. Kidus Workneh Abebe, December 2026.*

Security headers are easy to add, which makes it easy to add them without knowing what they stop. Scanners, WebGuard included, reward you for having them, and a checklist culture grows around the grade. This write-up goes the other way: for each header it names the attack it blocks, the attack it does not, and the mistake people make with it. It ends with Content-Security-Policy, the one header where "present" and "protective" are furthest apart.

Two things hold for every header below:

- **They are instructions to the browser.** They protect your *users* from attacks that run in their browsers. They do nothing for the server, an API called by `curl`, or a user on a browser that ignores them.
- **They are a second line of defence.** CSP does not fix an XSS bug, it makes one harder to exploit. HSTS does not make your TLS configuration good, it makes sure the browser uses it. Fix the bug first; then use the header to limit the damage from the next one.

## Strict-Transport-Security (HSTS)

**Defends against:** SSL stripping. A user types `example.com`, the browser starts over plain HTTP, and an attacker on the network (café Wi-Fi, a malicious router) answers that first request and keeps the user on HTTP, proxying everything. Redirecting HTTP to HTTPS does not help, because the attacker never forwards the redirect. HSTS tells the browser: for the next `max-age` seconds, never use plain HTTP for this host, and treat any certificate error as fatal with no "proceed anyway" button.

**Does not defend against:** the very first visit, before the browser has seen the header (trust on first use). Only the [HSTS preload list](https://hstspreload.org/) built into browsers closes that gap. It requires `max-age` of at least one year, `includeSubDomains` and the `preload` directive.

**Common mistakes:**

- Sending HSTS over plain HTTP. Browsers ignore it there (RFC 6797 §8.1), because an attacker could inject it too. WebGuard therefore only checks HSTS on HTTPS responses. A site served only over HTTP gets `WG-NO-HTTPS` or `WG-NO-HTTPS-REDIRECT` instead, which is the real problem.
- A short `max-age` (WebGuard flags anything under a year). Every expiry reopens the first-visit gap.
- Leaving out `includeSubDomains`. An attacker who can get a user onto `http://anything.example.com` can set cookies for `example.com` from there, even if the main site is HTTPS-only.
- Treating it as easy to undo. Once a browser has cached a two-year policy, the only way back is to serve `max-age=0` over HTTPS and wait for every user to return. Make sure every subdomain really works over HTTPS first.

## X-Content-Type-Options: nosniff

**Defends against:** MIME sniffing. Older browsers guessed a response's type from its content, so an uploaded "image" or a JSON response containing attacker-controlled text could be run as HTML or script. With `nosniff`, a browser refuses a script or stylesheet whose `Content-Type` is wrong. It also lets Chromium's cross-origin read blocking protect JSON and HTML responses better.

**Does not defend against:** a server that sends the wrong `Content-Type` itself, such as user uploads served as `text/html`. Serve user content from a separate domain with correct types and `Content-Disposition: attachment`.

**Common mistakes:** almost none. This is the one header with essentially no cost, which is why missing it is a cheap fix but only a low-severity finding.

## Framing: CSP `frame-ancestors` and X-Frame-Options

**Defends against:** clickjacking. An attacker's page loads yours in an invisible iframe and gets the user to click "Delete account" or "Transfer" while they think they are clicking something else.

**The modern control is `frame-ancestors`.** `X-Frame-Options` supports only `DENY` and `SAMEORIGIN`. Its `ALLOW-FROM` option was never widely implemented and is ignored by current browsers. CSP's `frame-ancestors` can list exactly which origins may frame you, and when both headers are present, browsers that support CSP Level 2 use `frame-ancestors`. WebGuard reports a site protected only by `X-Frame-Options` as information, not as a problem. Juice Shop is an example.

**Common mistake:** putting `frame-ancestors` in a `<meta http-equiv="Content-Security-Policy">` tag. Browsers ignore it there, because by the time the meta tag is parsed the page is already inside the frame. It must be an HTTP header. WebGuard applies the same rule when it reads meta policies.

## Referrer-Policy

**Defends against:** leaking URLs to third parties. When a user follows a link or a page loads a third-party script, image or analytics beacon, the browser may send the current URL in the `Referer` header. If that URL contains a password reset token, a session ID, a document ID or search terms, the third party now has it.

**Why missing it is only low severity:** modern browsers already default to `strict-origin-when-cross-origin`, which sends only the origin (`https://example.com/`) to other sites and nothing when going from HTTPS to HTTP. Setting the header explicitly still matters for older browsers and makes the intent clear. What deserves the warning is a policy that *weakens* the default: `unsafe-url`, or `no-referrer-when-downgrade` (the old default). WebGuard flags those.

**Common mistake:** relying on the policy to protect secrets in URLs. Don't put secrets in URLs at all. They also end up in server logs, proxy logs and browser history.

## Permissions-Policy

**Defends against:** your page, or a script or iframe embedded in it, using powerful browser features it has no need for: camera, microphone, geolocation, payment, USB. `camera=()` disables the camera for the page and everything it embeds, so a compromised ad iframe cannot ask for it.

**Does not defend against:** much on its own. Every one of these features already needs the user's permission. This is defence in depth, which is why WebGuard rates a missing policy as information and why OWASP ASVS 5.0 has no requirement for it.

## Cookies are headers too

`Set-Cookie` attributes do as much as any security header:

| Attribute | Defends against |
|---|---|
| `Secure` | The cookie being sent over plain HTTP, where a network attacker can read it |
| `HttpOnly` | Script, including injected XSS, reading the session cookie. XSS can still *act* as the user, but cannot steal the session and reuse it later |
| `SameSite=Lax` or `Strict` | Cross-site requests carrying the cookie: most CSRF |
| `__Host-` prefix | The browser rejects the cookie unless it is `Secure`, has `Path=/` and has no `Domain`, so a compromised or HTTP-only subdomain cannot overwrite it (cookie tossing) |

WebGuard only demands `HttpOnly` on session-like names (`session`, `sid`, `token`, `auth`, ...). Plenty of cookies are legitimately read by JavaScript, and flagging every one would teach people to ignore the finding.

## Headers that do not help (any more)

A scanner that rewards these would be giving bad advice, so WebGuard does not check them:

- **X-XSS-Protection.** It controlled the "XSS auditor", which Chrome removed in 2019 (it could be abused to selectively disable legitimate scripts and leak data) and Firefox never had. If you send it, send `0`.
- **Public-Key-Pins (HPKP).** It let a site brick itself for months with one wrong pin, and browsers removed it.
- **Expect-CT.** Certificate Transparency is now enforced by browsers anyway, and the header is deprecated.

## Why a strict CSP is the hardest one to get right

Every header above is a fixed string: copy it in and you are done. Content-Security-Policy is different, because it describes *your application*: every script it loads, from where, and how. That is why WebGuard has seven CSP finding IDs and a separate parser, and why most real-world policies do not do their main job.

### What CSP is for

CSP's main job is to stop injected script from running. Suppose an attacker gets `<script>steal()</script>` or `<img src=x onerror=steal()>` into your page through an XSS bug. A good policy means the browser refuses to run it. Everything else CSP can do (framing, `form-action`, mixed content) is secondary.

### Problem 1: `'unsafe-inline'` switches the main protection off

Most XSS payloads are inline scripts or inline event handlers. A policy with `script-src 'self' 'unsafe-inline'` lets them all run. It looks like a policy, but against XSS it does almost nothing. Sites add `'unsafe-inline'` because their pages are full of inline `<script>` blocks and `onclick=` attributes, and removing them means changing the application, not the web server.

### Problem 2: allowlists do not work

The classic approach is an allowlist of hosts: `script-src 'self' https://cdn.example.net https://www.google-analytics.com`. The trouble is that allowing a host allows *every* script on it. If any allowed host has a JSONP endpoint (`/api?callback=anything`) or hosts an old library that executes code from the DOM (an AngularJS version, for example), the attacker loads that and runs what they like, while staying inside your policy.

Google measured this at scale ([Weichselbaum, Spagnuolo, Lekies and Janc, *CSP Is Dead, Long Live CSP!*, ACM CCS 2016](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/)). Across 26,011 unique policies, they found bypasses in 94.72% of the distinct policies. 75.81% of distinct policies used script allowlists that let an attacker bypass CSP, and 14 of the 15 most commonly allowed script domains had unsafe endpoints. A big CDN or a shared analytics domain is the worst thing to put on an allowlist, and also the most common.

### Problem 3: `'unsafe-eval'`

Some frameworks and template engines compile code at runtime with `eval()` or `new Function()`. Allowing that turns any injected string that reaches such a sink into code. It is less severe than `'unsafe-inline'` but often harder to remove, because it lives inside a dependency.

### What works: nonces and `'strict-dynamic'`

The approach that holds up is to trust *specific scripts*, not hosts:

```
Content-Security-Policy:
  script-src 'nonce-R4nd0mPerResp0nse' 'strict-dynamic' https: 'unsafe-inline';
  object-src 'none';
  base-uri 'none'
```

```html
<script nonce="R4nd0mPerResp0nse" src="/app.js"></script>
```

- **The nonce** is a fresh random value (128 bits or more) for every response. The server puts it in the header and on each `<script>` tag it trusts. An injected script does not know this response's nonce, so it does not run.
- **`'strict-dynamic'`** lets a trusted script load further scripts (bundle splitting, tag managers) without listing their hosts. Trust flows from the nonce, not from an allowlist.
- **`https:` and `'unsafe-inline'`** are there only for old browsers. CSP Level 3 browsers ignore `'unsafe-inline'` once a nonce or hash is present, and ignore host and scheme sources under `'strict-dynamic'`. So the same header is strict for modern browsers and still works on old ones. WebGuard follows these rules, which is why it does not flag `'unsafe-inline'` sitting next to a nonce.
- **`object-src 'none'`** closes plugin-based script execution, and **`base-uri 'none'`** stops an injected `<base href>` from redirecting every relative script URL to the attacker. These are the two directives people forget, and WebGuard has a finding for each.

A static site can use **hashes** instead (`'sha256-...'` of each inline script's content), which need no per-response value.

### Why it is still hard after you know the answer

- **Nonces must be per response.** The server has to generate one and template it into every script tag, so the nonce lives in the application, not the web server. A CDN that caches the HTML caches the nonce too. WebGuard's nginx snippet uses `$request_id` as the nonce, but that only works if the application puts the same value on its tags.
- **Inline event handlers cannot carry a nonce.** Every `onclick="..."` and `href="javascript:..."` has to become an `addEventListener` call in a script file. In an older application, that is the actual work.
- **Third-party code.** Ad scripts, chat widgets and tag managers inject scripts and styles in ways that may break under a strict policy, and you cannot change them.
- **Several policies combine, and some do not count.** A response can carry several CSP headers plus `<meta>` tags, and the browser enforces *all* of them, so a weakness only matters if every policy has it. `Content-Security-Policy-Report-Only` enforces nothing. A scanner that just greps for `unsafe-inline` gets both cases wrong. WebGuard parses every enforced policy and reports a script weakness only when all of them share it.
- **Rolling it out.** The safe path is to ship the policy as `Report-Only`, collect violation reports, and fix what breaks before enforcing. The reports are noisy, because browser extensions inject scripts too. It takes weeks, not an afternoon.
- **CSP does not see DOM XSS sinks.** A nonced script that writes attacker input into `innerHTML` is still trusted. Trusted Types (`require-trusted-types-for 'script'`) addresses that, and is the next step after a nonce-based policy.

### An honest note on the WebGuard lab

The hardened nginx in the [lab](../webguard/lab/) uses `script-src 'self'`, and WebGuard grades it A. That is fine *for that site*, because it serves no JavaScript at all. On a real application, `'self'` is an allowlist with the problems above: any JSONP endpoint or user-uploaded `.js` on your own origin becomes a bypass. WebGuard flags wildcards, `http:`/`https:`/`data:` sources and `'unsafe-*'`, but cannot know whether your own origin hosts a gadget. That is a limit of passive scanning worth stating plainly: a good grade means no known-bad patterns, not that the policy is unbreakable.

## What the lab shows

The same nginx image with two configurations ([weak](../webguard/lab/nginx-weak.conf), [hardened](../webguard/lab/nginx-good.conf)), scanned by WebGuard:

| | Weak nginx | Hardened nginx |
|---|---|---|
| Headers sent | `Server: nginx/1.27.5`, `X-Powered-By: PHP/7.4.3`, `Set-Cookie: sessionid=***; Path=/` | HSTS (2 years, subdomains), CSP (`default-src 'none'` and the rest), `nosniff`, `strict-origin-when-cross-origin`, Permissions-Policy, `__Host-` cookie with `Secure; HttpOnly; SameSite=Lax`, `Server: nginx` |
| Findings | 19 (2 critical, 4 high, 6 medium, 5 low, 2 info) | 1 (info: the `Server` header still names nginx) |
| Grade | 0/100, F | 100/100, A |

The full reports are in [webguard/examples/](../webguard/examples/), and each finding there carries the nginx and Apache configuration that fixes it.

## If you only do five things

1. Serve everything over HTTPS, redirect HTTP to it, and send HSTS with `max-age` of at least a year and `includeSubDomains`.
2. Mark session cookies `Secure; HttpOnly; SameSite=Lax`, ideally with the `__Host-` prefix.
3. Send `X-Content-Type-Options: nosniff` and `frame-ancestors 'self'` (or `'none'`). These are cheap.
4. Start a nonce-based CSP in `Report-Only` mode with `object-src 'none'` and `base-uri 'none'`, and plan the work to enforce it.
5. Stop sending version numbers in `Server` and `X-Powered-By`. They don't make you vulnerable, they make you easier to target.

## References

- [OWASP ASVS 5.0](https://github.com/OWASP/ASVS/tree/master/5.0), chapter V3 (Web Frontend Security), requirements 3.3 (cookies) and 3.4 (browser security mechanism headers)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) and [Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) (W3C)
- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797): HTTP Strict Transport Security
- [Referrer Policy](https://www.w3.org/TR/referrer-policy/) (W3C)
- L. Weichselbaum, M. Spagnuolo, S. Lekies, A. Janc: [CSP Is Dead, Long Live CSP! On the Insecurity of Whitelists and the Future of Content Security Policy](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/), ACM CCS 2016
- [WebGuard finding catalogue](../webguard/docs/findings.md): every check, with severity, references and fixes
