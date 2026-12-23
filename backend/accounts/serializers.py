from django.contrib.auth import password_validation
from django.contrib.auth.tokens import default_token_generator
from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils.encoding import force_str
from django.utils.http import urlsafe_base64_decode
from rest_framework import serializers
from rest_framework_simplejwt.serializers import PasswordField, TokenObtainPairSerializer

from .models import User, normalize_email

# Hashing is deliberately slow, so a huge "password" could tie up the server.
# No real password needs more than this.
MAX_PASSWORD_LENGTH = 128


def password_field():
    return serializers.CharField(write_only=True, max_length=MAX_PASSWORD_LENGTH,
                                 trim_whitespace=False, style={'input_type': 'password'})


class LoginSerializer(TokenObtainPairSerializer):
    """Sign-in that ignores capitals in the email and refuses oversized passwords."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['password'] = PasswordField(max_length=MAX_PASSWORD_LENGTH)

    def validate(self, attrs):
        attrs[self.username_field] = normalize_email(attrs.get(self.username_field))
        return super().validate(attrs)


class UserSerializer(serializers.ModelSerializer):
    """The signed-in user's own profile. Role and verification can't be changed here."""

    class Meta:
        model = User
        fields = ['id', 'email', 'first_name', 'last_name', 'role', 'email_verified', 'date_joined']
        read_only_fields = ['id', 'email', 'role', 'email_verified', 'date_joined']


class RegisterSerializer(serializers.ModelSerializer):
    """Sign-up. Everyone starts as a student; an admin can promote them later."""

    password = password_field()

    class Meta:
        model = User
        fields = ['email', 'first_name', 'last_name', 'password']

    def validate_email(self, value):
        value = normalize_email(value)
        if User.objects.filter(email=value).exists():
            raise serializers.ValidationError('An account with this email already exists.')
        return value

    def validate(self, attrs):
        user = User(email=attrs['email'], first_name=attrs.get('first_name', ''),
                    last_name=attrs.get('last_name', ''))
        try:
            password_validation.validate_password(attrs['password'], user)
        except DjangoValidationError as e:
            raise serializers.ValidationError({'password': list(e.messages)})
        return attrs

    def create(self, validated_data):
        return User.objects.create_user(**validated_data)


class ChangePasswordSerializer(serializers.Serializer):
    current_password = password_field()
    new_password = password_field()

    def validate_current_password(self, value):
        if not self.context['request'].user.check_password(value):
            raise serializers.ValidationError('Current password is incorrect.')
        return value

    def validate_new_password(self, value):
        try:
            password_validation.validate_password(value, self.context['request'].user)
        except DjangoValidationError as e:
            raise serializers.ValidationError(list(e.messages))
        return value


class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField(max_length=2000)


class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField()


class PasswordResetConfirmSerializer(serializers.Serializer):
    uid = serializers.CharField(max_length=64)
    token = serializers.CharField(max_length=100)
    new_password = password_field()

    default_error = 'This reset link is invalid or has expired.'

    def validate(self, attrs):
        try:
            user = User.objects.get(pk=force_str(urlsafe_base64_decode(attrs['uid'])), is_active=True)
        except (User.DoesNotExist, ValueError, TypeError, OverflowError):
            raise serializers.ValidationError(self.default_error)
        if not default_token_generator.check_token(user, attrs['token']):
            raise serializers.ValidationError(self.default_error)
        try:
            password_validation.validate_password(attrs['new_password'], user)
        except DjangoValidationError as e:
            raise serializers.ValidationError({'new_password': list(e.messages)})
        attrs['user'] = user
        return attrs
