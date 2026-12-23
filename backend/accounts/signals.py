import logging

from django.contrib.auth.signals import user_login_failed
from django.dispatch import receiver

logger = logging.getLogger('accounts.security')


def _client_ip(request):
    return getattr(request, 'META', {}).get('REMOTE_ADDR', 'unknown') if request else 'unknown'


def _mask(email):
    """a****@example.com: enough to spot a pattern without logging the full address."""
    local, _, domain = (email or '').partition('@')
    return f'{local[:1]}****@{domain}' if domain else '****'


@receiver(user_login_failed)
def log_failed_login(sender, credentials, request=None, **kwargs):
    logger.warning('Failed sign-in for %s from %s', _mask(credentials.get('email')), _client_ip(request))
