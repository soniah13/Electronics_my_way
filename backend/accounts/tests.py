import re

from django.core import mail
from django.core.cache import cache
from django.urls import reverse
from rest_framework.test import APITestCase

from .models import User

PASSWORD = 'Resistor-Ohm-4821'


class AuthTestCase(APITestCase):
    def setUp(self):
        cache.clear()  # reset rate limits between tests

    def make_user(self, email='amina@example.com', **extra):
        return User.objects.create_user(email=email, password=PASSWORD, **extra)

    def login(self, email='amina@example.com', password=PASSWORD):
        return self.client.post(reverse('accounts:login'), {'email': email, 'password': password})

    def auth(self, access):
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {access}')


class UserModelTests(AuthTestCase):
    def test_email_is_lowercased_and_password_hashed_with_argon2(self):
        user = self.make_user(email='Amina@Example.COM')
        self.assertEqual(user.email, 'amina@example.com')
        self.assertTrue(user.password.startswith('argon2'))

    def test_new_users_are_students(self):
        self.assertEqual(self.make_user().role, User.Role.STUDENT)

    def test_superuser_is_admin(self):
        admin = User.objects.create_superuser(email='admin@example.com', password=PASSWORD)
        self.assertTrue(admin.is_staff and admin.is_superuser)
        self.assertEqual(admin.role, User.Role.ADMIN)
        self.assertTrue(admin.is_instructor)


class RegisterTests(AuthTestCase):
    url = reverse('accounts:register')

    def test_register_returns_user_and_tokens(self):
        res = self.client.post(self.url, {'email': 'brian@example.com', 'password': PASSWORD,
                                          'first_name': 'Brian'})
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.data['user']['role'], 'student')
        self.assertIn('access', res.data)
        self.assertNotIn('password', res.data['user'])

    def test_cannot_choose_own_role(self):
        res = self.client.post(self.url, {'email': 'brian@example.com', 'password': PASSWORD,
                                          'role': 'admin'})
        self.assertEqual(res.status_code, 201)
        self.assertEqual(User.objects.get(email='brian@example.com').role, 'student')

    def test_duplicate_email_rejected_case_insensitively(self):
        self.make_user()
        res = self.client.post(self.url, {'email': 'AMINA@example.com', 'password': PASSWORD})
        self.assertEqual(res.status_code, 400)

    def test_weak_password_rejected(self):
        res = self.client.post(self.url, {'email': 'brian@example.com', 'password': 'password'})
        self.assertEqual(res.status_code, 400)
        self.assertIn('password', res.data)


class LoginLogoutTests(AuthTestCase):
    def test_login_and_get_profile(self):
        self.make_user()
        res = self.login()
        self.assertEqual(res.status_code, 200)
        self.auth(res.data['access'])
        me = self.client.get(reverse('accounts:me'))
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.data['email'], 'amina@example.com')

    def test_wrong_password_rejected(self):
        self.make_user()
        self.assertEqual(self.login(password='wrong-password').status_code, 401)

    def test_inactive_user_cannot_login(self):
        self.make_user(is_active=False)
        self.assertEqual(self.login().status_code, 401)

    def test_profile_needs_sign_in(self):
        self.assertEqual(self.client.get(reverse('accounts:me')).status_code, 401)

    def test_profile_update_cannot_change_role(self):
        self.make_user()
        self.auth(self.login().data['access'])
        res = self.client.patch(reverse('accounts:me'), {'first_name': 'Amina', 'role': 'admin'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['first_name'], 'Amina')
        self.assertEqual(res.data['role'], 'student')

    def test_refresh_rotates_and_old_token_is_blacklisted(self):
        self.make_user()
        refresh = self.login().data['refresh']
        url = reverse('accounts:token-refresh')
        first = self.client.post(url, {'refresh': refresh})
        self.assertEqual(first.status_code, 200)
        self.assertNotEqual(first.data['refresh'], refresh)
        self.assertEqual(self.client.post(url, {'refresh': refresh}).status_code, 401)

    def test_logout_blacklists_refresh_token(self):
        self.make_user()
        tokens = self.login().data
        self.auth(tokens['access'])
        res = self.client.post(reverse('accounts:logout'), {'refresh': tokens['refresh']})
        self.assertEqual(res.status_code, 205)
        again = self.client.post(reverse('accounts:token-refresh'), {'refresh': tokens['refresh']})
        self.assertEqual(again.status_code, 401)

    def test_cannot_log_out_someone_elses_token(self):
        self.make_user()
        self.make_user(email='brian@example.com')
        amina = self.login().data
        brian = self.login(email='brian@example.com').data
        self.auth(amina['access'])
        res = self.client.post(reverse('accounts:logout'), {'refresh': brian['refresh']})
        self.assertEqual(res.status_code, 400)


class PasswordTests(AuthTestCase):
    def test_change_password_signs_out_everywhere(self):
        user = self.make_user()
        tokens = self.login().data
        self.auth(tokens['access'])
        res = self.client.post(reverse('accounts:password-change'),
                               {'current_password': PASSWORD, 'new_password': 'Capacitor-Farad-7390'})
        self.assertEqual(res.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.check_password('Capacitor-Farad-7390'))
        again = self.client.post(reverse('accounts:token-refresh'), {'refresh': tokens['refresh']})
        self.assertEqual(again.status_code, 401)

    def test_change_password_needs_current_password(self):
        self.make_user()
        self.auth(self.login().data['access'])
        res = self.client.post(reverse('accounts:password-change'),
                               {'current_password': 'wrong', 'new_password': 'Capacitor-Farad-7390'})
        self.assertEqual(res.status_code, 400)

    def test_reset_flow(self):
        user = self.make_user()
        res = self.client.post(reverse('accounts:password-reset'), {'email': 'amina@example.com'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)
        uid, token = re.search(r'uid=([^&\s]+)&token=(\S+)', mail.outbox[0].body).groups()

        res = self.client.post(reverse('accounts:password-reset-confirm'),
                               {'uid': uid, 'token': token, 'new_password': 'Inductor-Henry-5512'})
        self.assertEqual(res.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.check_password('Inductor-Henry-5512'))

        # The link works only once.
        res = self.client.post(reverse('accounts:password-reset-confirm'),
                               {'uid': uid, 'token': token, 'new_password': 'Diode-Volt-3307'})
        self.assertEqual(res.status_code, 400)

    def test_reset_does_not_reveal_unknown_emails(self):
        known = self.make_user()
        a = self.client.post(reverse('accounts:password-reset'), {'email': known.email})
        b = self.client.post(reverse('accounts:password-reset'), {'email': 'nobody@example.com'})
        self.assertEqual(a.status_code, b.status_code)
        self.assertEqual(a.data, b.data)
        self.assertEqual(len(mail.outbox), 1)


class ThrottleTests(AuthTestCase):
    def test_login_is_rate_limited(self):
        self.make_user()
        codes = [self.login(password='wrong-password').status_code for _ in range(11)]
        self.assertEqual(codes[-1], 429)


class HealthTests(AuthTestCase):
    def test_health_is_public(self):
        res = self.client.get(reverse('health'))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {'status': 'ok'})
