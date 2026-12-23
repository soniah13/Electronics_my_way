import hashlib

from rest_framework.throttling import SimpleRateThrottle

from .models import normalize_email


class EmailRateThrottle(SimpleRateThrottle):
    """Limits attempts per email address, not just per IP.

    The IP limit alone doesn't stop an attacker who spreads guesses for one
    account across many IPs, or who floods someone's inbox with reset emails.
    """

    scope = 'auth_email'

    def get_cache_key(self, request, view):
        email = normalize_email(request.data.get('email') if hasattr(request.data, 'get') else '')
        if not email:
            return None  # nothing to key on; the IP limit still applies
        digest = hashlib.sha256(email.encode()).hexdigest()  # keep raw emails out of the cache
        return self.cache_format % {'scope': self.scope, 'ident': digest}
