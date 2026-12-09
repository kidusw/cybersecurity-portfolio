"""nginx and Apache httpd configuration snippets for every finding ID.

Snippets are starting points to adapt, not drop-in files: values such as
the CSP sources, certificate paths and cookie names depend on the site.
Where the fix is not web-server configuration (an expired certificate, a
framework's debug mode), the snippet is a short comment saying what to do
on that server. A test checks that every catalogue ID has both snippets.
"""

from __future__ import annotations

from types import MappingProxyType

SERVERS = ("nginx", "apache")

_HSTS_NGINX = """\
# server { listen 443 ssl; ... }
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;"""
_HSTS_APACHE = """\
# <VirtualHost *:443> ... (needs mod_headers)
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains\""""

_CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"
_CSP_NGINX = f"""\
# Start with Content-Security-Policy-Report-Only, then switch once nothing breaks.
add_header Content-Security-Policy "{_CSP}" always;"""
_CSP_APACHE = f"""\
# Start with Content-Security-Policy-Report-Only, then switch once nothing breaks.
Header always set Content-Security-Policy "{_CSP}\""""

_SCRIPT_NGINX = """\
# Replace script sources with 'self' plus a per-response nonce set by the app:
add_header Content-Security-Policy
    "script-src 'self' 'nonce-$request_id'; object-src 'none'; base-uri 'none'" always;
# The application must put the same nonce on each <script nonce="..."> tag."""
_SCRIPT_APACHE = """\
# Replace script sources with 'self' plus a per-response nonce set by the app
# (mod_unique_id provides UNIQUE_ID):
Header always set Content-Security-Policy \\
    "script-src 'self' 'nonce-%{UNIQUE_ID}e'; object-src 'none'; base-uri 'none'"
# The application must put the same nonce on each <script nonce="..."> tag."""

_COOKIE_FLAGS_NGINX = """\
# nginx 1.19.3+ when proxying to the application:
proxy_cookie_flags ~ secure httponly samesite=lax;
# Better: set the flags where the cookie is created, in the application."""
_COOKIE_FLAGS_APACHE = """\
# mod_headers; better: set the flags where the cookie is created, in the application.
Header always edit Set-Cookie "^((?!.*;\\s*Secure).*)$" "$1; Secure"
Header always edit Set-Cookie "^((?!.*;\\s*HttpOnly).*)$" "$1; HttpOnly"
Header always edit Set-Cookie "^((?!.*;\\s*SameSite).*)$" "$1; SameSite=Lax\""""

_REDIRECT_NGINX = """\
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}"""
_REDIRECT_APACHE = """\
<VirtualHost *:80>
    ServerName example.com
    Redirect permanent / https://example.com/
</VirtualHost>"""

_CERT_NGINX = """\
# Renew or reissue the certificate, then point nginx at the new files:
ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
# Automate renewal: certbot renew --deploy-hook "systemctl reload nginx\""""
_CERT_APACHE = """\
# Renew or reissue the certificate, then point Apache at the new files:
SSLCertificateFile    /etc/letsencrypt/live/example.com/fullchain.pem
SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem
# Automate renewal: certbot renew --deploy-hook "systemctl reload apache2\""""

_DOTFILES_NGINX = """\
# Deny every dotfile and dot-directory except ACME challenges:
location ~ /\\.(?!well-known) {
    deny all;
    return 404;
}"""
_DOTFILES_APACHE = """\
# Deny every dotfile and dot-directory except ACME challenges:
<LocationMatch "/\\.(?!well-known)">
    Require all denied
</LocationMatch>"""

_SNIPPETS: dict[str, dict[str, str]] = {
    # --- headers ---------------------------------------------------------------
    "WG-HSTS-MISSING": {"nginx": _HSTS_NGINX, "apache": _HSTS_APACHE},
    "WG-HSTS-SHORT": {"nginx": _HSTS_NGINX, "apache": _HSTS_APACHE},
    "WG-HSTS-NO-SUBDOMAINS": {"nginx": _HSTS_NGINX, "apache": _HSTS_APACHE},
    "WG-CSP-MISSING": {"nginx": _CSP_NGINX, "apache": _CSP_APACHE},
    "WG-CSP-NO-SCRIPT-SRC": {"nginx": _CSP_NGINX, "apache": _CSP_APACHE},
    "WG-CSP-UNSAFE-INLINE": {"nginx": _SCRIPT_NGINX, "apache": _SCRIPT_APACHE},
    "WG-CSP-UNSAFE-EVAL": {"nginx": _SCRIPT_NGINX, "apache": _SCRIPT_APACHE},
    "WG-CSP-WILDCARD": {"nginx": _SCRIPT_NGINX, "apache": _SCRIPT_APACHE},
    "WG-CSP-NO-OBJECT-SRC": {
        "nginx": "# Add to the existing policy (one Content-Security-Policy header only):\n"
        "add_header Content-Security-Policy \"...; object-src 'none'\" always;",
        "apache": "# Add to the existing policy (one Content-Security-Policy header only):\n"
        "Header always set Content-Security-Policy \"...; object-src 'none'\"",
    },
    "WG-CSP-NO-BASE-URI": {
        "nginx": "# Add to the existing policy (one Content-Security-Policy header only):\n"
        "add_header Content-Security-Policy \"...; base-uri 'none'\" always;",
        "apache": "# Add to the existing policy (one Content-Security-Policy header only):\n"
        "Header always set Content-Security-Policy \"...; base-uri 'none'\"",
    },
    "WG-XCTO-MISSING": {
        "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
        "apache": 'Header always set X-Content-Type-Options "nosniff"',
    },
    "WG-FRAMING": {
        "nginx": "add_header Content-Security-Policy \"frame-ancestors 'self'\" always;\n"
        "# Optional fallback for very old browsers:\n"
        'add_header X-Frame-Options "SAMEORIGIN" always;',
        "apache": "Header always set Content-Security-Policy \"frame-ancestors 'self'\"\n"
        "# Optional fallback for very old browsers:\n"
        'Header always set X-Frame-Options "SAMEORIGIN"',
    },
    "WG-REFERRER-POLICY": {
        "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        "apache": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
    },
    "WG-PERMISSIONS-POLICY": {
        "nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), '
        'payment=()" always;',
        "apache": 'Header always set Permissions-Policy "camera=(), microphone=(), '
        'geolocation=(), payment=()"',
    },
    # --- cookies ---------------------------------------------------------------
    "WG-COOKIE-NO-SECURE": {"nginx": _COOKIE_FLAGS_NGINX, "apache": _COOKIE_FLAGS_APACHE},
    "WG-COOKIE-NO-HTTPONLY": {"nginx": _COOKIE_FLAGS_NGINX, "apache": _COOKIE_FLAGS_APACHE},
    "WG-COOKIE-NO-SAMESITE": {"nginx": _COOKIE_FLAGS_NGINX, "apache": _COOKIE_FLAGS_APACHE},
    "WG-COOKIE-NO-PREFIX": {
        "nginx": "# Rename the cookie in the application: __Host-session=...; Path=/; Secure\n"
        "# (no Domain attribute). nginx cannot safely rename cookies for you.",
        "apache": "# Rename the cookie in the application: __Host-session=...; Path=/; Secure\n"
        "# (no Domain attribute). Apache cannot safely rename cookies for you.",
    },
    # --- transport -------------------------------------------------------------
    "WG-NO-HTTPS": {
        "nginx": "server {\n"
        "    listen 443 ssl;\n"
        "    http2 on;\n"
        "    server_name example.com;\n"
        "    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\n"
        "    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n"
        "    ssl_protocols TLSv1.2 TLSv1.3;\n"
        "}\n" + _REDIRECT_NGINX,
        "apache": "<VirtualHost *:443>\n"
        "    ServerName example.com\n"
        "    SSLEngine on\n"
        "    SSLCertificateFile    /etc/letsencrypt/live/example.com/fullchain.pem\n"
        "    SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem\n"
        "    SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
        "</VirtualHost>\n" + _REDIRECT_APACHE,
    },
    "WG-NO-HTTPS-REDIRECT": {"nginx": _REDIRECT_NGINX, "apache": _REDIRECT_APACHE},
    # --- TLS ---------------------------------------------------------------------
    "WG-TLS-EXPIRED": {"nginx": _CERT_NGINX, "apache": _CERT_APACHE},
    "WG-TLS-NOT-YET-VALID": {"nginx": _CERT_NGINX, "apache": _CERT_APACHE},
    "WG-TLS-EXPIRING-SOON": {"nginx": _CERT_NGINX, "apache": _CERT_APACHE},
    "WG-TLS-HOSTNAME-MISMATCH": {"nginx": _CERT_NGINX, "apache": _CERT_APACHE},
    "WG-TLS-UNTRUSTED": {
        "nginx": "# Serve the full chain (leaf + intermediates), not just the leaf:\n"
        "ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;",
        "apache": "# Serve the full chain (leaf + intermediates), not just the leaf\n"
        "# (Apache 2.4.8+ reads intermediates from the same file):\n"
        "SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem",
    },
    "WG-TLS-SELF-SIGNED": {"nginx": _CERT_NGINX, "apache": _CERT_APACHE},
    "WG-TLS-LEGACY-PROTOCOL": {
        "nginx": "ssl_protocols TLSv1.2 TLSv1.3;",
        "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
    },
    "WG-TLS-WEAK-KEY": {
        "nginx": "# Reissue with a stronger key, e.g.:\n"
        "#   certbot certonly --key-type ecdsa --elliptic-curve secp256r1 -d example.com\n"
        + _CERT_NGINX,
        "apache": "# Reissue with a stronger key, e.g.:\n"
        "#   certbot certonly --key-type ecdsa --elliptic-curve secp256r1 -d example.com\n"
        + _CERT_APACHE,
    },
    "WG-TLS-WEAK-SIGNATURE": {"nginx": _CERT_NGINX, "apache": _CERT_APACHE},
    # --- disclosure ----------------------------------------------------------------
    "WG-SERVER-VERSION": {
        "nginx": "# http { ... }\nserver_tokens off;",
        "apache": "ServerTokens Prod\nServerSignature Off",
    },
    "WG-POWERED-BY": {
        "nginx": "# When proxying to the application:\n"
        "proxy_hide_header X-Powered-By;\n"
        "proxy_hide_header X-AspNet-Version;\n"
        "proxy_hide_header X-AspNetMvc-Version;\n"
        "proxy_hide_header X-Generator;",
        "apache": "Header always unset X-Powered-By\n"
        "Header always unset X-AspNet-Version\n"
        "Header always unset X-AspNetMvc-Version\n"
        "Header always unset X-Generator\n"
        "# PHP itself: expose_php = Off in php.ini",
    },
    "WG-DIRECTORY-LISTING": {
        "nginx": "autoindex off;",
        "apache": "<Directory /var/www/html>\n    Options -Indexes\n</Directory>",
    },
    "WG-VERBOSE-ERROR": {
        "nginx": "# Turn off the framework's debug mode first (DEBUG=False, NODE_ENV=production,\n"
        "# APP_DEBUG=false ...). When proxying, also replace upstream error pages:\n"
        "proxy_intercept_errors on;\n"
        "error_page 500 502 503 504 /50x.html;",
        "apache": "# Turn off the framework's debug mode first (DEBUG=False, NODE_ENV=production,\n"
        "# APP_DEBUG=false, display_errors = Off ...). Then serve generic pages:\n"
        "ErrorDocument 500 /errors/500.html\n"
        "ProxyErrorOverride On",
    },
    # --- exposure ------------------------------------------------------------------
    "WG-GIT-EXPOSED": {"nginx": _DOTFILES_NGINX, "apache": _DOTFILES_APACHE},
    "WG-ENV-EXPOSED": {"nginx": _DOTFILES_NGINX, "apache": _DOTFILES_APACHE},
}

SNIPPETS = MappingProxyType({k: MappingProxyType(v) for k, v in _SNIPPETS.items()})


def fixes_for(finding_id: str) -> dict[str, str]:
    """Copy of the snippets for finding_id, or {} if there are none."""
    return dict(SNIPPETS.get(finding_id, {}))
