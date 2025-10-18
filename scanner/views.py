# scanner/views.py 
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.forms import UserCreationForm
from .forms import ScanForm
from .models import NetworkScan
from .utils import NetworkScanner, WebAppScanner 
import json
import requests
import uuid
import io
import os
from rest_framework.authtoken.models import Token 

from django.http import HttpResponse
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor, black
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from collections import Counter


def _dedupe_vulns(vulns):
    """Return a deduplicated list of vulnerabilities preserving order.
    Dedup key: (name, details) when available, otherwise name+description.
    """
    seen = set()
    out = []
    for v in (vulns or []):
        name = v.get('name') if isinstance(v, dict) else str(v)
        details = v.get('details', '') if isinstance(v, dict) else ''
        key = (name, details)
        if key in seen:
            continue
        seen.add(key)
        out.append(v)
    return out


def _sanitize_results(results):
    """Normalize results structure: unique ports per host, fill missing fields with 'N/A'."""
    # If results is a dict, try to locate the list of hosts under common keys
    if isinstance(results, dict):
        # Prefer common keys
        for key in ('results', 'hosts', 'data'):
            if key in results and isinstance(results[key], list):
                results = results[key]
                break
        else:
            # If dict appears to be a single host (has 'ip'), wrap it
            if 'ip' in results:
                results = [results]
            else:
                # Try to find any list value that looks like hosts
                candidate = None
                for v in results.values():
                    if isinstance(v, list):
                        candidate = v
                        break
                results = candidate or []

    sanitized = []
    for host in (results or []):
        # Coerce falsy values to 'N/A' to avoid None in templates
        ip = host.get('ip') or 'N/A'
        status = host.get('status') or 'N/A'
        os_field = host.get('os') or 'N/A'
        h = {
            'ip': ip,
            'status': status,
            'os': os_field
        }
        ports = host.get('ports') or []
        # Deduplicate ports by port number, keep first occurrence
        port_map = {}
        for p in ports:
            num = p.get('port')
            if num is None:
                continue
            if num in port_map:
                continue
            port_map[num] = {
                'port': num,
                'state': p.get('state') or 'N/A',
                'service': p.get('service') or 'N/A',
                'version': p.get('version') or 'N/A'
            }
        h['ports'] = list(port_map.values())
        sanitized.append(h)
    return sanitized


@login_required
def dashboard(request):
    scans = NetworkScan.objects.filter(user=request.user)
    return render(request, 'dashboard.html', {'scans': scans})


@login_required
def run_scan(request):
    if request.method == 'POST':
        form = ScanForm(request.POST)
        if form.is_valid():
            target = form.cleaned_data['target_ip']
            # Redirige para cualquier IP local
            if target.startswith(('192.168.', '10.', '172.16.', '127.')):
                return redirect('download_local_script')
            else:
                token = uuid.uuid4()
                scan = NetworkScan.objects.create(
                    user=request.user,
                    target_ip=target,
                    scan_type=form.cleaned_data['scan_type'],
                    results=json.dumps({"status": "pending_verification"}),
                    vulnerabilities=[{'name': 'Pendiente de verificación'}],
                    token=token
                )
                return render(request, 'verify.html', {'scan': scan, 'token': token})
    else:
        form = ScanForm()
    return render(request, 'run_scan.html', {'form': form})


@login_required
def verify_scan(request, scan_id):
    scan = NetworkScan.objects.get(id=scan_id)
    if scan.user != request.user:
        return redirect('dashboard')

    # MEJORA: Intenta https primero, luego http para la verificación.
    protocols_to_try = ['https', 'http']
    verification_successful = False
    
    try:
        for proto in protocols_to_try:
            try:
                verify_url = f"{proto}://{scan.target_ip}/netaudit-verify.txt"
                response = requests.get(verify_url, timeout=7)
                if response.status_code == 200 and response.text.strip() == str(scan.token):
                    verification_successful = True
                    break # Salimos del bucle si la verificación es exitosa
            except requests.RequestException:
                continue # Si un protocolo falla, prueba el siguiente

        if verification_successful:
            if scan.scan_type == 'web_audit':
                scanner = WebAppScanner(scan.target_ip)
                audit_data = scanner.audit()
            else:  # Escaneo de red tradicional
                scanner = NetworkScanner()
                audit_data = scanner.audit_network(scan.target_ip, scan.scan_type)

            scan.results = audit_data['results']
            scan.vulnerabilities = audit_data['vulnerabilities']
            scan.end_time = audit_data['end_time']
        else:
            scan.vulnerabilities = [{'name': 'Verificación fallida', 'description': 'No se encontró el token en el archivo netaudit-verify.txt o el archivo no es accesible.', 'risk': 'N/A'}]
        
        scan.save()

    except Exception as e: # Captura otros errores inesperados
        scan.vulnerabilities = [{'name': 'Error inesperado', 'description': f'Ocurrió un error inesperado durante el escaneo: {e}', 'risk': 'N/A'}]
        scan.save()
    return redirect('scan_results', scan_id=scan.id)


@login_required
def retry_scan(request, scan_id):
    """
    Permite reintentar un escaneo fallido, reutilizando el token y la configuración.
    """
    scan = get_object_or_404(NetworkScan, id=scan_id, user=request.user)

    # Solo permite reintentar escaneos públicos que tienen un flujo de verificación
    if scan.scan_type in ['web_audit', 'ports']:
        # Restablece el estado del escaneo para un nuevo intento de verificación
        scan.vulnerabilities = [{'name': 'Pendiente de verificación'}]
        scan.results = json.dumps({"status": "pending_verification"})
        scan.end_time = None
        scan.save()
        
        # Redirige a la página de verificación, reutilizando el token existente
        return render(request, 'verify.html', {'scan': scan, 'token': scan.token})
    
    # Si no es un escaneo público, simplemente redirige al dashboard
    return redirect('dashboard')


@login_required
def scan_results(request, scan_id):
    scan = NetworkScan.objects.get(id=scan_id)
    if scan.user != request.user:
        return redirect('dashboard')
    # Pre-procesamos y saneamos datos para evitar duplicados y campos vacíos
    # A veces `results` o `vulnerabilities` se guardaron como JSON string; convertirlos a estructuras Python
    try:
        raw_results = scan.results
        if isinstance(raw_results, str):
            try:
                raw_results = json.loads(raw_results)
            except Exception:
                raw_results = []
        # Asegurarnos de trabajar con lista de hosts cuando sea aplicable
        results = raw_results if isinstance(raw_results, list) else raw_results
    except Exception:
        results = []

    try:
        raw_vulns = scan.vulnerabilities
        if isinstance(raw_vulns, str):
            try:
                raw_vulns = json.loads(raw_vulns)
            except Exception:
                raw_vulns = []
        vulns_list = raw_vulns if isinstance(raw_vulns, list) else raw_vulns
    except Exception:
        vulns_list = []

    # Normalizamos y deduplicamos
    sanitized_results = _sanitize_results(results if isinstance(results, list) else (results.get('hosts', []) if isinstance(results, dict) else []))
    sanitized_vulns = _dedupe_vulns(vulns_list if isinstance(vulns_list, list) else [])

    # Resumen (para mostrar en plantilla / PDF)
    vuln_counts = Counter(v.get('risk', 'Indeterminado') for v in sanitized_vulns if isinstance(v, dict))
    summary = {
        'total_hosts': len(sanitized_results),
        'critical': vuln_counts.get('Crítico', 0),
        'high': vuln_counts.get('Alto', 0),
        'medium': vuln_counts.get('Medio', 0),
    }

    context = {
        'scan': scan,
        'sanitized_results': sanitized_results,
        'sanitized_vulns': sanitized_vulns,
        'summary': summary
    }
    return render(request, 'results.html', context)


@login_required
def generate_pdf(request, scan_id):
    scan = NetworkScan.objects.get(id=scan_id)
    if scan.user != request.user:
        return redirect('dashboard')

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter,
                            rightMargin=inch, leftMargin=inch,
                            topMargin=inch, bottomMargin=inch)
    
    styles = getSampleStyleSheet()
    story = []

    # --- LEYENDA DE ÍCONOS ---
    story.append(Paragraph("<b>Leyenda de Símbolos</b>", styles['h3']))
    story.append(Paragraph("🔐: Indica una vulnerabilidad o un hallazgo de seguridad.", styles['Normal']))
    story.append(Spacer(1, 0.2*inch))
    # Título del reporte
    story.append(Paragraph(f"<b>Reporte de Auditoría de Red</b>", styles['Heading1']))
    story.append(Spacer(1, 0.2*inch))

    # Información del escaneo
    scan_info_data = [
        [Paragraph("<b>ID del Scan:</b>", styles['Normal']), Paragraph(str(scan.id), styles['Normal'])],
        [Paragraph("<b>Objetivo:</b>", styles['Normal']), Paragraph(scan.target_ip, styles['Normal'])],
        [Paragraph("<b>Usuario:</b>", styles['Normal']), Paragraph(scan.user.username, styles['Normal'])],
        [Paragraph("<b>Fecha:</b>", styles['Normal']), Paragraph(scan.start_time.strftime('%Y-%m-%d %H:%M:%S'), styles['Normal'])],
        [Paragraph("<b>Tipo de Scan:</b>", styles['Normal']), Paragraph(scan.get_scan_type_display(), styles['Normal'])],
    ]
    scan_info_table = Table(scan_info_data, colWidths=[1.5*inch, 5*inch])
    scan_info_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
    ]))
    story.append(scan_info_table)
    story.append(Spacer(1, 0.3*inch))

    # --- RESUMEN EJECUTIVO ---
    story.append(Paragraph("<b>Resumen Ejecutivo</b>", styles['Heading2']))
    
    # Pre-procesamos para evitar duplicados y vacíos (coincide con la vista web)
    try:
        results_raw = scan.results if isinstance(scan.results, list) else []
    except Exception:
        results_raw = []
    sanitized_results = _sanitize_results(results_raw)
    sanitized_vulns = _dedupe_vulns(scan.vulnerabilities if isinstance(scan.vulnerabilities, list) else [])

    # Contadores para el resumen
    total_hosts = len(sanitized_results)
    vuln_counts = Counter(v.get('risk', 'Indeterminado') for v in sanitized_vulns if isinstance(v, dict))
    open_ports_list = [p['port'] for h in sanitized_results if h.get('status') == 'up' for p in h.get('ports', []) if p.get('state') == 'open']
    common_ports = Counter(open_ports_list).most_common(5)

    summary_data = [
        [Paragraph("<b>Hosts Escaneados:</b>", styles['Normal']), Paragraph(str(total_hosts), styles['Normal'])],
        [Paragraph("<b>Vulnerabilidades Críticas:</b>", styles['Normal']), Paragraph(str(vuln_counts.get('Crítico', 0)), styles['Normal'])],
        [Paragraph("<b>Vulnerabilidades Altas:</b>", styles['Normal']), Paragraph(str(vuln_counts.get('Alto', 0)), styles['Normal'])],
        [Paragraph("<b>Vulnerabilidades Medias:</b>", styles['Normal']), Paragraph(str(vuln_counts.get('Medio', 0)), styles['Normal'])],
    ]
    summary_table = Table(summary_data, colWidths=[2*inch, 4.5*inch])
    summary_table.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'TOP'), ('LEFTPADDING', (0,0), (-1,-1), 0)]))
    story.append(summary_table)
    story.append(Spacer(1, 0.2*inch))

    if common_ports:
        story.append(Paragraph("<b>Puertos Abiertos Más Frecuentes:</b>", styles['Normal']))
        ports_summary_data = [["Puerto", "Frecuencia"]]
        ports_summary_data.extend([[str(p), str(c)] for p, c in common_ports])
        ports_summary_table = Table(ports_summary_data, colWidths=[2*inch, 4.5*inch])
        ports_summary_table.setStyle(TableStyle([('ALIGN', (0,0), (-1,-1), 'LEFT'), ('GRID', (0,0), (-1,-1), 0.5, black)]))
        story.append(ports_summary_table)

    story.append(Spacer(1, 0.3*inch))

    # --- RESUMEN DE VULNERABILIDADES (AGRUPADO) ---
    story.append(Paragraph("<b>Resumen de Vulnerabilidades</b>", styles['Heading2']))
    
    if not sanitized_vulns:
        story.append(Paragraph("No se encontraron vulnerabilidades.", styles['Normal']))
    else:
        grouped_vulns = {}
        for vuln in sanitized_vulns:
            name = vuln.get('name', 'Vulnerabilidad sin nombre')
            if name not in grouped_vulns:
                grouped_vulns[name] = vuln.copy()
                grouped_vulns[name]['all_details'] = [vuln.get('details', 'Sin detalles.')]
            else:
                grouped_vulns[name]['all_details'].append(vuln.get('details', 'Sin detalles.'))

        for name, vuln_data in grouped_vulns.items():
            story.append(Spacer(1, 0.1*inch))
            story.append(Paragraph(f"🔐 <b>{name}</b>", styles['h3']))
            
            details_text = "<br/>".join(vuln_data['all_details'])
            vuln_details_data = [
                [Paragraph("<b>Riesgo:</b>", styles['Normal']), Paragraph(f"<b>{vuln_data.get('risk', 'No definido')}</b>", styles['Normal'])],
                [Paragraph("<b>Instancias Detectadas:</b>", styles['Normal']), Paragraph(details_text, styles['Normal'])],
                [Paragraph("<b>Peligro:</b>", styles['Normal']), Paragraph(f"{vuln_data.get('danger', 'Sin detalles de peligro.')}", styles['Normal'])],
                [Paragraph("<b>Solución Recomendada:</b>", styles['Normal']), Paragraph(f"{vuln_data.get('solution', 'No hay recomendación.')}", styles['Normal'])],
            ]

            vuln_table = Table(vuln_details_data, colWidths=[1.5*inch, 5*inch])
            vuln_table.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'TOP'), ('LEFTPADDING', (0,0), (-1,-1), 0)]))
            story.append(vuln_table)
            story.append(Spacer(1, 0.2*inch))

    story.append(Spacer(1, 0.3*inch))

    # Resultados detallados (se mantiene la lógica de tablas)
    story.append(Paragraph("<b>Resultados Detallados del Escaneo</b>", styles['Heading2']))
    
    table_style = TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), HexColor('#6a11cb')),
        ('TEXTCOLOR', (0, 0), (-1, 0), HexColor('#FFFFFF')),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), HexColor('#d9e7ff')),
        ('GRID', (0, 0), (-1, -1), 1, black)
    ])

    try:
        results = sanitized_results
        if not isinstance(results, list) or not results:
             story.append(Paragraph("No se encontraron resultados.", styles['Normal']))
        else:
            for host in results:
                story.append(Paragraph(f"<b>Host:</b> {host.get('ip', 'N/A')} | <b>Estado:</b> {host.get('status', 'N/A')}", styles['h3']))
                if 'ports' in host and host['ports']:
                    data = [['Puerto', 'Estado', 'Servicio', 'Versión']]
                    for port in host['ports']:
                        data.append([ # Usamos Paragraph para consistencia
                            Paragraph(str(port.get('port', 'No detectado')), styles['Normal']),
                            Paragraph(port.get('state', 'No detectado'), styles['Normal']),
                            Paragraph(port.get('service', 'No detectado'), styles['Normal']),
                            Paragraph(port.get('version', 'No detectado'), styles['Normal'])
                        ])
                    ports_table = Table(data, colWidths=[1.5*inch, 1.5*inch, 1.5*inch, 1.5*inch])
                    ports_table.setStyle(table_style)
                    story.append(ports_table)
                    story.append(Spacer(1, 0.2*inch))
                else:
                    story.append(Paragraph("No se detectaron puertos abiertos.", styles['Normal']))
                    story.append(Spacer(1, 0.2*inch))

    except Exception as e:
        story.append(Paragraph(f"Error al procesar los resultados: {e}", styles['Normal']))
        
    doc.build(story)
    
    response = HttpResponse(buffer.getvalue(), content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="scan_{scan.id}.pdf"'
    return response


# CORREGIDO: Nuevo flujo para inyectar el token en el script
@login_required
def download_local_script(request):
    from rest_framework.authtoken.models import Token # Se necesita aquí
    
    # Genera o recupera el token del usuario
    token, created = Token.objects.get_or_create(user=request.user)

    # Ruta del script local original
    script_path = os.path.join(os.path.dirname(__file__), 'static', 'scanner', 'local_scanner.py')
    
    if not os.path.exists(script_path):
        return HttpResponse("Error: Script local_scanner.py no encontrado en static/scanner/", status=404)

    with open(script_path, 'r') as f:
        script_content = f.read()

    # 1. Inyecta el token y el tipo de escaneo
    script_content = script_content.replace('args.token', f'"{token.key}"')
    script_content = script_content.replace('parser.add_argument("--token", required=True, help="Token de API")', '# Token integrado')

    response = HttpResponse(script_content, content_type='text/plain')
    response['Content-Disposition'] = 'attachment; filename="netaudit_scanner.py"'
    return response


def user_login(request):
    if request.method == 'POST':
        username = request.POST['username']
        password = request.POST['password']
        user = authenticate(request, username=username, password=password)
        if user:
            login(request, user)
            return redirect('dashboard')
    return render(request, 'login.html')

def user_logout(request):
    logout(request)
    return redirect('user_login')

def register(request):
    if request.method == 'POST':
        form = UserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            return redirect('dashboard')
    else:
        form = UserCreationForm()
    return render(request, 'register.html', {'form': form})