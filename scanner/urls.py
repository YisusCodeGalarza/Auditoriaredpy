from django.urls import path
from . import views, api

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('scan/', views.run_scan, name='run_scan'),
    path('results/<int:scan_id>/', views.scan_results, name='scan_results'),
    path('results/<int:scan_id>/pdf/', views.generate_pdf, name='generate_pdf'),
    path('verify/<int:scan_id>/', views.verify_scan, name='verify_scan'),
    path('retry/<int:scan_id>/', views.retry_scan, name='retry_scan'),
    path('download-script/', views.download_local_script, name='download_local_script'),
    path('download-script-page/', views.download_script_page, name='download_script_page'),
    path('api/upload_results/', api.UploadResults.as_view(), name='upload_results'),
    path('login/', views.user_login, name='user_login'),
    path('logout/', views.user_logout, name='user_logout'),
    path('register/', views.register, name='register'),
]
