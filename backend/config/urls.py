from django.contrib import admin
from django.http import JsonResponse
from django.urls import include, path


def health(request):
    """A quick 'is the API up?' check for monitoring and deployment."""
    return JsonResponse({'status': 'ok'})


urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/v1/health/', health, name='health'),
    path('api/v1/auth/', include('accounts.urls')),
]
