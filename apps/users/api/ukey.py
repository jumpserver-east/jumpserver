import base64
import secrets

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils.translation import gettext_lazy as _
from rest_framework import exceptions, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from authentication.errors import SessionEmptyError
from authentication.mixins import AuthMixin
from common.api import JMSModelViewSet
from common.permissions import OnlySuperUser
from ..models import UKey, User
from ..serializers import AdminUKeySerializer, UKeySerializer

__all__ = ['UserUKeyViewSet', 'AdminUserUKeyViewSet']


class UserUKeyViewSet(AuthMixin, viewsets.ModelViewSet):
    """
    Manage the USB keys of the current user. Those allowed to change users can
    also manage the keys of the users they administer.

    The bind page is also used while logging in, before the session is fully
    authenticated. Such a session may only enroll a first key: letting it
    replace or remove a key would bypass MFA with nothing but the password.
    """
    serializer_class = UKeySerializer
    search_fields = (
        "user__name",
        "u_key_serial",
    )
    filterset_fields = ("user",)
    # Access is decided in initial(), it depends on the login session state
    permission_classes = (AllowAny,)
    login_pending_actions = ("list", "create", "get_ukey_random", "metadata")

    ukey_user = None
    login_pending = True

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        self.ukey_user, self.login_pending = self._get_ukey_user()
        if self.login_pending and self.action not in self.login_pending_actions:
            raise exceptions.PermissionDenied()

    def _get_ukey_user(self):
        """Return (user, login_pending), never trusting a user id sent by the client"""
        request = self.request
        if request.user.is_authenticated:
            # Third party logins are authenticated by Django before MFA is done
            return request.user, bool(request.session.get('auth_mfa_required'))
        try:
            return self.get_user_from_session(), True
        except SessionEmptyError:
            raise exceptions.NotAuthenticated()

    def _get_managed_users(self):
        """Users of the current org whose keys can be managed, besides the current user"""
        user = self.ukey_user
        if self.login_pending or not user.has_perm('users.change_user'):
            return User.objects.none()
        users = User.get_org_users()
        if not user.is_superuser:
            users = users.exclude(id__in=User.get_super_admins().values('id'))
        return users

    def get_queryset(self):
        if not self.ukey_user:
            return UKey.objects.none()
        own = Q(user=self.ukey_user)
        # Without an explicit user only list the own keys, the bind page takes the first one
        if self.action == 'list' and not self.request.query_params.get('user'):
            return UKey.objects.filter(own)
        return UKey.objects.filter(own | Q(user__in=self._get_managed_users().values('id')))

    def _get_enroll_user(self):
        user_id = self.request.data.get('user')
        if self.login_pending or not user_id or str(user_id) == str(self.ukey_user.pk):
            return self.ukey_user
        try:
            user = self._get_managed_users().filter(pk=user_id).first()
        except ValidationError:
            user = None
        if not user:
            raise exceptions.PermissionDenied()
        return user

    def perform_create(self, serializer):
        with transaction.atomic():
            if self.login_pending:
                # Lock the user so that parallel requests cannot both enroll
                user = User.objects.select_for_update().get(pk=self.ukey_user.pk)
                if user.user_usb_key.exists():
                    raise exceptions.PermissionDenied(_('USB Key is already bound'))
            serializer.save(user=self._get_enroll_user())

    @action(detail=False, methods=["get"], url_path="random")
    def get_ukey_random(self, *args, **kwargs):
        random_bytes = secrets.token_bytes(32)
        return Response({"msg": base64.b16encode(random_bytes)}, status=200)


class AdminUserUKeyViewSet(JMSModelViewSet):
    """Manage the USB keys of all users, for system admins only"""
    serializer_class = AdminUKeySerializer
    permission_classes = (OnlySuperUser,)
    search_fields = ("user__username", "user__name", "u_key_serial")
    filterset_fields = ("user", "u_key_serial")
    ordering_fields = ("u_key_serial", "date_created", "date_updated")
    ordering = ("-date_created",)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        # MFAMiddleware only replaces the response, the view has already run by then
        if request.session.get('auth_mfa_required'):
            raise exceptions.PermissionDenied()

    def get_queryset(self):
        return UKey.objects.all().select_related("user")
