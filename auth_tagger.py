"""
BlessedOps Auth Tagger — Burp Suite Extension (Python)

Auto-tags HTTP requests containing auth-related endpoints and flags
requests missing CSRF protection. Works with Burp Suite (Jython).

Features:
- Tags requests as [LOGIN], [RESET], [TOKEN], [ADMIN] based on URL patterns
- Highlights auth requests in Proxy history with custom colors
- Flags POST/PUT/DELETE requests missing CSRF tokens
- Multilingual: catches French auth patterns (connexion, mot-de-passe, etc.)

Install:
1. Extender > Options > Python Environment > set Jython standalone JAR
2. Extender > Extensions > Add > Extension Type: Python > Select this file
"""

from burp import IBurpExtender, IHttpListener, IScannerCheck
import re

# Auth endpoint patterns (EN + FR)
AUTH_PATTERNS = {
    "ADMIN": [
        r"admin", r"administrator", r"backoffice", r"\bbo\b",
        r"dashboard", r"cms", r"console", r"backend", r"staff"
    ],
    "RESET": [
        r"reset", r"forgot", r"recover", r"oubli",
        r"reinitialiser", r"mot[-_]?de[-_]?passe"
    ],
    "TOKEN": [
        r"token", r"jwt", r"session", r"refresh",
        r"access[-_]?token", r"grant_type=", r"jeton"
    ],
    "LOGIN": [
        r"login", r"sign[-_]?in", r"auth(enticate)?",
        r"connexion", r"connecter", r"identification"
    ]
}

# CSRF token field names to look for
CSRF_FIELDS = [
    "csrf", "xsrf", "_token", "authenticity_token",
    "csrfmiddlewaretoken", "__requestverificationtoken",
    "antiforgery", "csrf_token", "csrftoken"
]

# Highlight colors (Burp color constants)
COLORS = {
    "ADMIN": "red",
    "RESET": "orange",
    "TOKEN": "yellow",
    "LOGIN": "cyan",
    "CSRF_MISSING": "magenta"
}


class BurpExtender(IBurpExtender, IHttpListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("BlessedOps Auth Tagger")
        callbacks.registerHttpListener(self)

        self.stats = {"ADMIN": 0, "RESET": 0, "TOKEN": 0, "LOGIN": 0, "CSRF_MISSING": 0}

        print("=" * 50)
        print("  BlessedOps Auth Tagger v1.0")
        print("  Auto-tagging auth endpoints + CSRF checker")
        print("=" * 50)

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if not messageIsRequest:
            return

        request = messageInfo.getRequest()
        analyzed = self._helpers.analyzeRequest(messageInfo)
        url = str(analyzed.getUrl())
        method = analyzed.getMethod()

        # Tag auth endpoints
        tag = self._classify(url)
        if tag:
            self.stats[tag] += 1
            comment = "[{}] {}".format(tag, url.split("?")[0][-60:])
            messageInfo.setComment(comment)
            messageInfo.setHighlight(COLORS.get(tag, "gray"))
            print("[{}] {} {}".format(tag, method, url[:100]))

        # Check for missing CSRF on state-changing requests
        if method in ("POST", "PUT", "DELETE", "PATCH"):
            if not self._has_csrf(request, analyzed):
                self.stats["CSRF_MISSING"] += 1
                existing = messageInfo.getComment() or ""
                messageInfo.setComment(existing + " [NO-CSRF]")
                if not tag:
                    messageInfo.setHighlight(COLORS["CSRF_MISSING"])
                print("[NO-CSRF] {} {}".format(method, url[:100]))

    def _classify(self, url):
        """Match URL against auth patterns."""
        for tag, patterns in AUTH_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, url, re.IGNORECASE):
                    return tag
        return None

    def _has_csrf(self, request, analyzed):
        """Check if request contains a CSRF token in headers, body, or cookies."""
        # Check headers
        headers = analyzed.getHeaders()
        for header in headers:
            header_lower = header.lower()
            for field in CSRF_FIELDS:
                if field in header_lower:
                    return True

        # Check body parameters
        body_offset = analyzed.getBodyOffset()
        body = self._helpers.bytesToString(request[body_offset:]).lower()
        for field in CSRF_FIELDS:
            if field in body:
                return True

        return False
