from django.contrib import admin
from .models import NetworkScan

@admin.register(NetworkScan)
class NetworkScanAdmin(admin.ModelAdmin):
    """
    Configuración para el modelo NetworkScan en el panel de administración de Django.
    """
    list_display = ('target_ip', 'user', 'scan_type', 'start_time')
    list_filter = ('scan_type', 'user', 'start_time')
    search_fields = ('target_ip', 'user__username')
    readonly_fields = ('start_time', 'end_time', 'results', 'vulnerabilities', 'token')
    