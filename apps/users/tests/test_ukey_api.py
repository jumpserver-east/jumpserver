import time

from django.test import TestCase

from orgs.models import Organization
from rbac.builtin import BuiltinRole
from users.models import UKey, User

URL = '/api/v1/users/ukeys/'


class UserUKeyApiTest(TestCase):
    def setUp(self):
        self.victim = self._user('victim')
        self.other = self._user('other')

    @staticmethod
    def _user(name):
        return User.objects.create(username=name, name=name, email=f'{name}@example.com')

    @staticmethod
    def _key(user, serial='OLD'):
        return UKey.objects.create(user=user, u_key_serial=serial, u_key_public_key='aa')

    def _post(self, user, serial='NEW'):
        data = {'user': str(user.id), 'u_key_serial': serial, 'u_key_public_key': 'bb'}
        return self.client.post(URL, data, content_type='application/json')

    def _password_ok(self, user, expired=False):
        session = self.client.session
        session.update({
            'user_id': str(user.id), 'auth_password': 1,
            'auth_password_expired_at': time.time() + (-1 if expired else 600),
        })
        session.save()

    def _login(self, user, mfa_required=0):
        self.client.force_login(user, backend='authentication.backends.base.JMSModelBackend')
        session = self.client.session
        session['auth_mfa_required'] = mfa_required
        session.save()

    def _assert_key_untouched(self, key):
        url = f'{URL}{key.id}/'
        patch = {'u_key_serial': 'EVIL', 'u_key_public_key': 'cc'}
        self.client.patch(url, patch, content_type='application/json')
        self.client.put(url, patch, content_type='application/json')
        self.client.delete(url)
        self.assertEqual(UKey.objects.get(id=key.id).u_key_serial, 'OLD')

    def test_anonymous_is_rejected(self):
        key = self._key(self.victim)
        self.assertIn(self._post(self.other).status_code, (401, 403))
        self.assertIn(self.client.get(URL, {'user': str(self.victim.id)}).status_code, (401, 403))
        self._assert_key_untouched(key)
        self.assertEqual(UKey.objects.count(), 1)

    def test_expired_password_session_is_rejected(self):
        self._password_ok(self.victim, expired=True)
        self.assertIn(self._post(self.victim).status_code, (401, 403))
        self.assertFalse(UKey.objects.exists())

    def test_pending_login_can_enroll_only_first_key(self):
        self._password_ok(self.victim)
        self.assertEqual(self.client.get(URL).json(), [])
        self.assertEqual(self._post(self.victim, 'OLD').status_code, 201)
        self.assertEqual(self._post(self.victim, 'SECOND').status_code, 403)
        self._assert_key_untouched(self.victim.user_usb_key.get())

    def test_pending_login_cannot_bind_for_another_user(self):
        self._password_ok(self.other)
        self._post(self.victim)
        self.assertFalse(self.victim.user_usb_key.exists())

    def test_third_party_login_waiting_for_mfa_is_pending(self):
        key = self._key(self.victim)
        self._login(self.victim, mfa_required=1)
        self._post(self.victim)
        self._assert_key_untouched(key)
        self.assertEqual(self.victim.user_usb_key.count(), 1)

    def test_authenticated_user_manages_own_keys_only(self):
        mine, theirs = self._key(self.other, 'MINE'), self._key(self.victim)
        self._login(self.other)
        self.assertEqual([k['id'] for k in self.client.get(URL).json()], [str(mine.id)])
        self._assert_key_untouched(theirs)
        res = self.client.patch(f'{URL}{mine.id}/', {'u_key_serial': 'MINE2'}, content_type='application/json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.client.delete(f'{URL}{mine.id}/').status_code, 204)

    def test_admin_manages_keys_of_others(self):
        self.other.system_roles.add_role_system_admin()
        Organization.default().add_member(self.victim)
        self._login(self.other)
        self.assertEqual(self._post(self.victim).status_code, 201)
        key = self.victim.user_usb_key.get()
        self.assertFalse(self.other.user_usb_key.exists())
        self.assertEqual(self.client.get(URL).json(), [])
        listed = self.client.get(URL, {'user': str(self.victim.id)}).json()
        self.assertEqual([k['id'] for k in listed], [str(key.id)])
        patch = {'u_key_serial': 'NEW2', 'user': str(self.other.id)}
        res = self.client.patch(f'{URL}{key.id}/', patch, content_type='application/json')
        self.assertEqual(res.status_code, 200)
        key.refresh_from_db()
        self.assertEqual((key.u_key_serial, key.user_id), ('NEW2', self.victim.id))
        self.assertEqual(self.client.delete(f'{URL}{key.id}/').status_code, 204)

    def test_admin_waiting_for_mfa_cannot_manage_others(self):
        self.other.system_roles.add_role_system_admin()
        key = self._key(self.victim)
        self._login(self.other, mfa_required=1)
        self._post(self.victim)
        self._assert_key_untouched(key)
        self.assertEqual(self.victim.user_usb_key.count(), 1)

    def test_org_admin_cannot_touch_system_admin(self):
        org = Organization.default()
        third = self._user('third')
        self.victim.system_roles.add_role_system_admin()
        for user in (self.victim, third):
            org.add_member(user)
        org.add_member(self.other, BuiltinRole.org_admin.get_role())
        key = self._key(self.victim)
        self._login(self.other)
        self.client.cookies['X-JMS-ORG'] = str(org.id)
        self.assertEqual(self._post(third, 'THIRD').status_code, 201)
        self.assertEqual(self._post(self.victim).status_code, 403)
        self._assert_key_untouched(key)

    def test_normal_user_cannot_bind_for_others(self):
        self._login(self.other)
        self.assertEqual(self._post(self.victim).status_code, 403)
        self.assertEqual(self.client.get(URL, {'user': str(self.victim.id)}).json(), [])
        self.assertFalse(self.victim.user_usb_key.exists())
