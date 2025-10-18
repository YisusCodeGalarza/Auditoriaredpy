# scanner/models.py
from django.db import models
from django.contrib.auth.models import User
import uuid

class NetworkScan(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    target_ip = models.CharField(max_length=50)
    # CORREGIDO: Añadido 'local_full_scan' para el escaneo profesional
    scan_type = models.CharField(max_length=50, choices=[
        ('ping', 'Ping Sweep'), 
        ('ports', 'Port Scan'), 
        ('web_audit', 'Auditoría Web'), # NUEVO TIPO DE SCAN
        ('local_ping', 'Local Ping Sweep'), # Mantenido por si se usa
        ('local_full_scan', 'Local Full Scan')
    ])
    start_time = models.DateTimeField(auto_now_add=True)
    end_time = models.DateTimeField(null=True, blank=True)
    results = models.JSONField()
    vulnerabilities = models.JSONField(default=list) # CAMBIO: De TextField a JSONField
    report_file = models.FileField(upload_to='reports/', blank=True, null=True)
    token = models.UUIDField(default=uuid.uuid4, null=True, blank=True)

    def __str__(self):
        return f"Scan de {self.target_ip} por {self.user.username} ({self.scan_type})"

    def save(self, *args, **kwargs):
        """Normalize `results` and `vulnerabilities` before saving.

        This ensures strings containing JSON are parsed into Python objects
        and that the fields are at least empty list/dict instead of None.
        """
        import json

        # Normalize results: accept dict/list or JSON string
        try:
            if isinstance(self.results, str):
                self.results = json.loads(self.results)
        except Exception:
            # If parsing fails, keep as-is or set to empty list to avoid DB errors
            self.results = self.results or []

        # Normalize vulnerabilities: ensure it's a list
        try:
            if isinstance(self.vulnerabilities, str):
                self.vulnerabilities = json.loads(self.vulnerabilities)
        except Exception:
            self.vulnerabilities = self.vulnerabilities or []

        # Ensure non-None defaults
        if self.results is None:
            self.results = []
        if self.vulnerabilities is None:
            self.vulnerabilities = []

        super().save(*args, **kwargs)

    class Meta:
        ordering = ['-start_time']