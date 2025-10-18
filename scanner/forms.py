# scanner/forms.py
from django import forms

class ScanForm(forms.Form):
    target_ip = forms.CharField(label='IP, Rango o Dominio (ej. example.com)', max_length=100)
    scan_type = forms.ChoiceField(choices=[
        ('web_audit', 'Auditoría Web (para dominios públicos)'),
        ('ports', 'Escaneo de Puertos (para IPs públicas)')
    ], label='Tipo de Scan')