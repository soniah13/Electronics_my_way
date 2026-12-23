from rest_framework.permissions import BasePermission


class IsInstructor(BasePermission):
    """Allows instructors and admins: people who create and manage course content."""

    message = 'Only instructors can do this.'

    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.is_instructor)
