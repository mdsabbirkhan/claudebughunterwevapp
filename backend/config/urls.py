from django.contrib import admin
from django.urls import path, include

urlpatterns = [
    path('admin/', admin.site.urls),
    
    # API endpoints
    path('api/v1/auth/', include('authentication.urls')),
    path('api/v1/targets/', include('targets.urls')),
    path('api/v1/scans/', include('scan_engine.urls')),
    path('api/v1/findings/', include('findings.urls')),
    path('api/v1/ai/', include('ai_engine.urls')),
]
