import json
import time

from django.test import TestCase, override_settings
from gmssl import func, sm2

from orgs.models import Organization
from rbac.builtin import BuiltinRole
from users.models import UKey, User

URL = '/api/v1/users/ukeys/'


class UKeyApiTestBase(TestCase):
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


class UserUKeyApiTest(UKeyApiTestBase):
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


class AdminUserUKeyApiTest(UKeyApiTestBase):
    ADMIN_URL = '/api/v1/users/admin-ukeys/'
    MANAGE_URL = '/core/auth/ukey/manage/'

    def _admin_post(self, user, serial='NEW'):
        data = {'user': str(user.id), 'u_key_serial': serial, 'u_key_public_key': 'bb'}
        return self.client.post(self.ADMIN_URL, data, content_type='application/json')

    def test_super_admin_manages_all_keys(self):
        self.other.system_roles.add_role_system_admin()
        old = self._key(self.victim)
        self._login(self.other)
        self.assertEqual(self.client.get(self.MANAGE_URL).status_code, 200)
        self.assertEqual(self._admin_post(self.other).status_code, 201)
        page = self.client.get(self.ADMIN_URL, {'limit': 1, 'offset': 0}).json()
        self.assertEqual((page['count'], len(page['results'])), (2, 1))
        found = self.client.get(self.ADMIN_URL, {'limit': 15, 'offset': 0, 'q': 'victim'}).json()['results']
        self.assertEqual([(k['id'], k['username']) for k in found], [(str(old.id), 'victim')])
        self.assertNotIn('u_key_public_key', found[0])
        url = f'{self.ADMIN_URL}{old.id}/'
        res = self.client.patch(url, {'u_key_serial': 'NEW2'}, content_type='application/json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self._admin_post(self.victim, 'NEW2').status_code, 400)
        self.assertEqual(self.client.delete(url).status_code, 204)

    def _assert_no_admin_access(self):
        key = self._key(self.victim)
        url = f'{self.ADMIN_URL}{key.id}/'
        self.client.patch(url, {'u_key_serial': 'EVIL'}, content_type='application/json')
        self.client.delete(url)
        self._admin_post(self.other)
        self.assertNotEqual(self.client.get(self.ADMIN_URL).status_code, 200)
        self.assertNotEqual(self.client.get(self.MANAGE_URL).status_code, 200)
        self.assertEqual([k.u_key_serial for k in UKey.objects.all()], ['OLD'])

    def test_anonymous_has_no_admin_access(self):
        self._assert_no_admin_access()

    def test_normal_user_has_no_admin_access(self):
        self._login(self.other)
        self._assert_no_admin_access()

    def test_org_admin_has_no_admin_access(self):
        org = Organization.default()
        org.add_member(self.other, BuiltinRole.org_admin.get_role())
        self._login(self.other)
        self.client.cookies['X-JMS-ORG'] = str(org.id)
        self._assert_no_admin_access()

    def test_super_admin_waiting_for_mfa_has_no_admin_access(self):
        self.other.system_roles.add_role_system_admin()
        self._login(self.other, mfa_required=1)
        self._assert_no_admin_access()


@override_settings(SECURITY_MFA_BY_USBKEY=True)
class PersonalUKeyTest(UKeyApiTestBase):
    PERSONAL_URL = '/core/auth/profile/ukey/manage/'
    DISABLE_URL = '/core/auth/profile/ukey/disable/'
    SELECT_URL = '/api/v1/authentication/mfa/select/'

    def _bind_url(self, user):
        return f'/core/auth/ukey/{user.id}/bind/'

    def _disable(self, private_key, public_key):
        res = self.client.post(self.SELECT_URL, {'type': 'usbkey'}, content_type='application/json')
        challenge = res.json()['challenge']
        crypt = sm2.CryptSM2(private_key=private_key, public_key=public_key)
        code = json.dumps({
            'serial': 'OLD', 'signature': crypt.sign_with_sm3(challenge.encode(), func.random_hex(64))
        })
        return self.client.post(self.DISABLE_URL, {'code': code, 'mfa_type': 'usbkey'})

    def test_user_binds_and_removes_several_keys(self):
        self._login(self.victim)
        self.assertEqual(self.client.get(self.PERSONAL_URL).status_code, 200)
        for serial in ('ONE', 'TWO'):
            self.assertEqual(self._post(self.victim, serial).status_code, 201)
        self.assertEqual(self._post(self.victim, 'TWO').status_code, 400)
        listed = self.client.get(URL, {'user': str(self.victim.id)}).json()
        self.assertEqual({k['u_key_serial'] for k in listed}, {'ONE', 'TWO'})
        self.assertEqual(self.client.delete(f"{URL}{listed[0]['id']}/").status_code, 204)
        self.assertEqual(self.victim.user_usb_key.count(), 1)

    def test_personal_pages_need_login(self):
        self._password_ok(self.victim)
        self.assertEqual(self.client.get(self.PERSONAL_URL).status_code, 302)
        self.assertEqual(self.client.get(self.DISABLE_URL).status_code, 302)

    def test_bind_page_lists_keys_only_after_login(self):
        self._password_ok(self.victim)
        res = self.client.get(self._bind_url(self.victim))
        self.assertTemplateUsed(res, 'authentication/bind_ukey.html')
        self._login(self.victim)
        res = self.client.get(self._bind_url(self.victim))
        self.assertTemplateUsed(res, 'authentication/personal_ukey_manage.html')

    def test_disable_needs_a_valid_signature(self):
        private_key = func.random_hex(64)
        crypt = sm2.CryptSM2(private_key=private_key, public_key='')
        public_key = crypt._kg(int(private_key, 16), crypt.ecc_table['g'])
        UKey.objects.create(user=self.victim, u_key_serial='OLD', u_key_public_key=public_key)
        self._key(self.victim, 'SECOND')
        self._login(self.victim)
        self.assertEqual(self.client.get(self.DISABLE_URL).status_code, 200)

        res = self._disable(func.random_hex(64), public_key)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.victim.user_usb_key.count(), 2)

        res = self._disable(private_key, public_key)
        self.assertEqual(res.status_code, 302)
        self.assertFalse(self.victim.user_usb_key.exists())
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_admin_reset_mfa_removes_keys(self):
        self.other.system_roles.add_role_system_admin()
        Organization.default().add_member(self.victim)
        self._key(self.victim)
        self._key(self.other, 'KEEP')
        self._login(self.other)
        res = self.client.get(f'/api/v1/users/users/{self.victim.id}/mfa/reset/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual([k.u_key_serial for k in UKey.objects.all()], ['KEEP'])


@override_settings(SECURITY_MFA_BY_USBKEY=True, SECURITY_MFA_AUTH=0)
class LoginUKeyRuleTest(UKeyApiTestBase):
    GUARD_URL = '/core/auth/login/guard/'

    def _next_url(self, mfa_level=0, otp='', key=False):
        user = self.victim
        user.mfa_level, user.otp_secret_key = mfa_level, otp
        user.save()
        if key:
            self._key(user)
        session = self.client.session
        session['auth_backend'] = 'authentication.backends.base.JMSModelBackend'
        session.save()
        self._password_ok(user)
        return self.client.get(self.GUARD_URL).url

    def test_without_mfa_no_key_is_needed(self):
        self.assertNotIn('/bind/', self._next_url())
        self.assertIn('_auth_user_id', self.client.session)

    def test_with_mfa_but_nothing_set_up_must_bind(self):
        self.assertIn(f'/core/auth/ukey/{self.victim.id}/bind/', self._next_url(mfa_level=1))
        self.assertNotIn('_auth_user_id', self.client.session)

    @override_settings(SECURITY_MFA_AUTH=1)
    def test_with_global_mfa_but_nothing_set_up_must_bind(self):
        self.assertIn('/bind/', self._next_url())

    def test_with_otp_uses_otp_instead_of_binding(self):
        self.assertIn('/login/mfa/', self._next_url(mfa_level=1, otp='JBSWY3DPEHPK3PXP'))
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_with_key_must_verify_it(self):
        self.assertIn('/login/mfa/', self._next_url(mfa_level=1, key=True))
        self.assertNotIn('_auth_user_id', self.client.session)
