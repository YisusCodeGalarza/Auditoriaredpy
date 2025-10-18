# scanner/utils.py
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
import requests # ¡IMPORTANTE! Añadir esta línea
from datetime import datetime

VULNERABILITY_DEFINITIONS = {
    'FTP_OPEN': {
        'name': 'Servidor FTP expuesto (Puerto 21)',
        'description': 'El protocolo FTP transfiere datos, incluidas las credenciales de usuario, en texto plano, sin cifrado.',
        'danger': 'Un atacante en la misma red podría interceptar las credenciales y los archivos transferidos. El acceso anónimo, si está habilitado, permite a cualquiera acceder a los archivos.',
        'solution': 'Deshabilitar FTP y reemplazarlo por SFTP (SSH File Transfer Protocol) o FTPS (FTP over SSL/TLS), que cifran la conexión. Asegurarse de que el acceso anónimo esté deshabilitado.',
        'risk': 'Alto'
    },
    'SSH_OPEN': {
        'name': 'Servidor SSH expuesto (Puerto 22)',
        'description': 'SSH es un protocolo seguro para acceso remoto, pero una mala configuración puede ser un riesgo.',
        'danger': 'Contraseñas débiles pueden ser vulnerables a ataques de fuerza bruta. Permitir el acceso del usuario "root" aumenta el riesgo en caso de una brecha.',
        'solution': 'Utilizar autenticación basada en claves públicas en lugar de contraseñas. Deshabilitar el inicio de sesión como "root" (`PermitRootLogin no`).',
        'risk': 'Bajo / Medio'
    },
    'TELNET_OPEN': {
        'name': 'Servidor Telnet expuesto (Puerto 23)',
        'description': 'Telnet es un protocolo de acceso remoto obsoleto que no cifra la comunicación.',
        'danger': 'Toda la comunicación, incluidas las contraseñas, se envía en texto plano. Un atacante puede capturar fácilmente las credenciales y tomar control total del sistema.',
        'solution': 'Deshabilitar Telnet inmediatamente. Utilizar SSH como alternativa segura.',
        'risk': 'Crítico'
    },
    'HTTP_OPEN': {
        'name': 'Servidor web sin cifrado (Puerto 80)',
        'description': 'El sitio web se sirve a través de HTTP, que no cifra el tráfico entre el usuario y el servidor.',
        'danger': 'Un atacante puede interceptar y leer o modificar los datos intercambiados, como cookies de sesión, información de formularios y contraseñas.',
        'solution': 'Implementar TLS/SSL para servir el sitio a través de HTTPS (puerto 443) y redirigir todo el tráfico de HTTP a HTTPS.',
        'risk': 'Medio'
    },
    'SMB_OPEN': {
        'name': 'Servicio de compartición de archivos SMB expuesto (Puerto 445)',
        'description': 'El protocolo SMB se utiliza para compartir archivos en redes locales, principalmente en sistemas Windows.',
        'danger': 'Exponer SMB a internet es extremadamente peligroso. Ha sido el vector de ataque para gusanos notorios como WannaCry y NotPetya, que explotan vulnerabilidades para ejecutar código remoto.',
        'solution': 'Nunca exponer el puerto 445 a internet. Bloquearlo en el firewall. Si se necesita acceso remoto a archivos, usar una VPN.',
        'risk': 'Crítico'
    },
}

class NetworkScanner:
    def __init__(self, timeout=1):
        self.timeout = timeout

    def ping_host(self, ip):
        try:
            socket.setdefaulttimeout(self.timeout)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((ip, 80))
            sock.close()
            return ip
        except:
            return None

    def ping_sweep(self, network):
        try:
            net = ipaddress.ip_network(network, strict=False)
            ips = [str(ip) for ip in net.hosts()]
            live_hosts = []
            with ThreadPoolExecutor(max_workers=50) as executor:
                results = executor.map(self.ping_host, ips[:254])
                live_hosts = [ip for ip in results if ip]
            return live_hosts
        except ValueError:
            return []

    def port_scan(self, host, ports=[21, 22, 80, 443, 8080, 23, 445]):
        open_ports = []
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((host, port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass
        return open_ports

    def audit_network(self, target, scan_type='ping'):
        start_time = datetime.now()
        
        # Lógica de escaneo (simplificada para el servidor)
        if scan_type == 'ping':
            results = self.ping_sweep(target)
            vulns = f"Hosts vivos: {', '.join(results) if results else 'Ninguno'}"
            vulns = [] # No hay vulnerabilidades específicas en un ping sweep
            results = [{'ip': host, 'status': 'up', 'ports': []} for host in results]
        else: # ports
            live = self.ping_host(target)
            if live:
                open_ports = self.port_scan(target)
                ports_data = [{'port': p, 'state': 'open', 'service': 'N/A', 'version': 'N/A'} for p in open_ports]

                vulns = []
                port_map = {21: 'FTP_OPEN', 22: 'SSH_OPEN', 23: 'TELNET_OPEN', 80: 'HTTP_OPEN', 445: 'SMB_OPEN'}
                seen = set()
                for port in open_ports:
                    vuln_id = port_map.get(port)
                    if vuln_id:
                        vuln_data = VULNERABILITY_DEFINITIONS[vuln_id].copy()
                        # Añadimos contexto específico del host
                        vuln_data['details'] = f"Encontrado en el host {target} en el puerto {port}."
                        key = (vuln_data.get('name'), vuln_data.get('details'))
                        if key in seen:
                            continue
                        seen.add(key)
                        vulns.append(vuln_data)

                # Estructura unificada: lista de hosts
                results = [{
                    'ip': target,
                    'status': 'up',
                    'ports': ports_data
                }]
            else:
                # Asegurar que la estructura sea consistente incluso si el host no responde
                results = [{
                    'ip': target,
                    'status': 'down',
                    'ports': []
                }]
                vulns = [] # No hay vulnerabilidades si el host no responde
                
        return {
            'results': results,
            'vulnerabilities': vulns,
            'end_time': datetime.now()
        }
    

class WebAppScanner:
    def __init__(self, target):
        if not target.startswith(('http://', 'https://')):
            self.base_url = f"https://{target}"
        else:
            self.base_url = target
        self.results = {'security_headers': [], 'server_info': {}, 'robots_txt': {'found': False, 'content': ''}}
        self.vulnerabilities = [] # Ahora será una lista de diccionarios
        self.vuln_defs = {
            'HSTS_MISSING': {
                'name': 'Falta de cabecera Strict-Transport-Security (HSTS)',
                'description': 'Tu sitio no obliga a los navegadores a usar HTTPS de forma estricta.',
                'danger': 'Un atacante podría interceptar la conexión y degradarla a HTTP (inseguro), permitiendo ver o modificar lo que el usuario envía, como contraseñas o formularios.',
                'solution': 'Agrega la siguiente cabecera en la configuración de tu servidor web: `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`',
                'risk': 'Medio'
            },
            'X-Content-Type-Options_MISSING': {
                'name': 'Falta de cabecera X-Content-Type-Options',
                'description': 'El navegador puede intentar "adivinar" el tipo de contenido de un recurso, ignorando lo que el servidor indica.',
                'danger': 'Esto puede llevar a que un archivo inofensivo (ej. una imagen) sea interpretado como un script ejecutable, abriendo la puerta a ataques de Cross-Site Scripting (XSS).',
                'solution': 'Agrega la siguiente cabecera: `X-Content-Type-Options: nosniff`',
                'risk': 'Bajo'
            },
            'X-Frame-Options_MISSING': {
                'name': 'Falta de cabecera X-Frame-Options',
                'description': 'Tu sitio no especifica si puede ser incrustado en otros sitios web usando etiquetas como `<iframe>`.',
                'danger': 'Un atacante puede cargar tu sitio en un `<iframe>` invisible en su propia página y engañar a los usuarios para que hagan clic en botones o enlaces (ataque de "Clickjacking").',
                'solution': 'Agrega la siguiente cabecera: `X-Frame-Options: SAMEORIGIN` o `X-Frame-Options: DENY`',
                'risk': 'Medio'
            },
            'CSP_MISSING': {
                'name': 'Falta de cabecera Content-Security-Policy (CSP)',
                'description': 'Tu sitio no le dice al navegador qué fuentes de contenido (scripts, estilos, imágenes) son seguras y están permitidas.',
                'danger': 'Permite la ejecución de scripts maliciosos inyectados por un atacante (XSS), que pueden robar datos de sesión, redirigir usuarios o modificar la interfaz.',
                'solution': "Agrega una política restrictiva, por ejemplo: `Content-Security-Policy: default-src 'self';` y ajústala según las necesidades de tu sitio.",
                'risk': 'Alto'
            }
        }

    def check_security_headers(self, headers):
        """Analiza las cabeceras de seguridad HTTP."""
        header_map = {'Strict-Transport-Security': 'HSTS_MISSING', 'X-Content-Type-Options': 'X-Content-Type-Options_MISSING', 'X-Frame-Options': 'X-Frame-Options_MISSING', 'Content-Security-Policy': 'CSP_MISSING'}
        # Evitar duplicados: track by name+header
        seen = set()
        for header, vuln_id in header_map.items():
            if header not in headers:
                vuln = self.vuln_defs[vuln_id].copy()
                key = (vuln.get('name'), header)
                if key not in seen:
                    self.vulnerabilities.append(vuln)
                    seen.add(key)
                self.results['security_headers'].append({'header': header, 'status': 'Ausente', 'recommendation': self.vuln_defs[vuln_id]['solution']})
            else:
                self.results['security_headers'].append({'header': header, 'status': 'Presente', 'value': headers[header]})

    def check_robots_txt(self):
        """Busca y analiza el archivo robots.txt."""
        try:
            robots_url = f"{self.base_url}/robots.txt"
            response = requests.get(robots_url, timeout=5, headers={'User-Agent': 'NetAudit-Scanner'})
            if response.status_code == 200:
                self.results['robots_txt']['found'] = True
                self.results['robots_txt']['content'] = response.text
                if 'admin' in response.text or 'login' in response.text:
                    self.vulnerabilities.append({
                        'name': 'Exposición de rutas sensibles en robots.txt',
                        'description': 'El archivo `robots.txt` está destinado a los motores de búsqueda, pero a menudo revela la estructura de directorios y rutas que se intentan ocultar.',
                        'danger': 'Los atacantes usan `robots.txt` como un mapa para encontrar paneles de administración, APIs internas u otras áreas sensibles que no deberían ser públicas.',
                        'solution': 'No incluyas rutas sensibles en `robots.txt`. La seguridad por oscuridad no es efectiva. Protege esas rutas con autenticación y controles de acceso adecuados.',
                        'risk': 'Informativo'
                    })
        except requests.RequestException:
            pass # No se pudo acceder a robots.txt

    def audit(self):
        """Ejecuta la auditoría web completa."""
        start_time = datetime.now()
        try:
            response = requests.get(self.base_url, timeout=10, headers={'User-Agent': 'NetAudit-Scanner'})
            
            # 1. Analizar cabeceras
            self.check_security_headers(response.headers)

            # 2. Obtener información del servidor
            server_header = response.headers.get('Server', 'No revelado')
            self.results['server_info']['server_header'] = server_header
            if server_header != 'No revelado':
                self.vulnerabilities.append({
                    'name': 'Exposición de la tecnología del servidor (Server Header)',
                    'description': f'El servidor responde con la cabecera `Server: {server_header}`, revelando la tecnología y versión que se está utilizando.',
                    'danger': 'Un atacante puede usar esta información para buscar vulnerabilidades conocidas para esa versión específica del software del servidor (ej. Apache, Nginx, Gunicorn).',
                    'solution': 'Configura tu servidor web para que no envíe o modifique la cabecera `Server`. Por ejemplo, en Nginx con `server_tokens off;`.',
                    'risk': 'Bajo'
                })

            # 3. Analizar robots.txt
            self.check_robots_txt()

            # 4. Medir rendimiento
            self.results['performance'] = {'response_time_ms': response.elapsed.total_seconds() * 1000}

        except requests.RequestException as e:
            # Si no se puede conectar, crea una vulnerabilidad específica para informar del error.
            self.vulnerabilities.append({
                'name': 'Error de Conexión durante el Escaneo',
                'description': 'No se pudo establecer una conexión con el objetivo. El sitio puede estar caído, bloqueando solicitudes o tardando demasiado en responder.',
                'danger': 'No se pudo realizar la auditoría. El estado de seguridad del sitio es desconocido.',
                'solution': f'Verifica que el sitio {self.base_url} esté en línea y accesible. Intenta el escaneo de nuevo más tarde. Error detallado: {str(e)}',
                'risk': 'Indeterminado'
            })
            # Devuelve los resultados parciales y la vulnerabilidad de error.
            return {'results': self.results, 'vulnerabilities': self.vulnerabilities, 'end_time': datetime.now()}

        return {
            'results': self.results,
            'vulnerabilities': self.vulnerabilities,
            'end_time': datetime.now()
        }