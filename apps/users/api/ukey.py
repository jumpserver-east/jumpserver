import base64
import secrets

from django.db import transaction
from django.utils.translation import gettext_lazy as _
from rest_framework import exceptions, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from authentication.errors import SessionEmptyError
from authentication.mixins import AuthMixin
from ..models import UKey, User
from ..serializers import UKeySerializer


class UserUKeyViewSet(AuthMixin, viewsets.ModelViewSet):
    """
    Manage the USB keys of the current user only.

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

    def get_queryset(self):
        if not self.ukey_user:
            return UKey.objects.none()
        return UKey.objects.filter(user=self.ukey_user)

    def perform_create(self, serializer):
        with transaction.atomic():
            if self.login_pending:
                # Lock the user so that parallel requests cannot both enroll
                user = User.objects.select_for_update().get(pk=self.ukey_user.pk)
                if user.user_usb_key.exists():
                    raise exceptions.PermissionDenied(_('USB Key is already bound'))
            serializer.save(user=self.ukey_user)

    def perform_update(self, serializer):
        serializer.save(user=self.ukey_user)

    @action(detail=False, methods=["get"], url_path="random")
    def get_ukey_random(self, *args, **kwargs):
        random_bytes = secrets.token_bytes(32)
        return Response({"msg": base64.b16encode(random_bytes)}, status=200)
