# scanner/static/scanner/local_scanner.py
import nmap
import requests
import json
import argparse
import socket
from concurrent.futures import ThreadPoolExecutor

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
        'danger': 'Toda la comunicación, incluidas las credenciales, se envía en texto plano. Un atacante puede capturar fácilmente las credenciales y tomar control total del sistema.',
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

class LocalScanner:
    def __init__(self, target, scan_type, token, api_url="http://127.0.0.1:8000/api/upload_results/"):
        self.target = target
        self.scan_type = scan_type
        self.token = token
        self.api_url = api_url
        self.nm = nmap.PortScanner()

    def scan_network(self):
        # Implementa un escaneo completo (agresivo)
        self.nm.scan(self.target, arguments='-A -T5')
        results = []
        for host in self.nm.all_hosts():
            host_data = {
                'ip': host,
                'status': self.nm[host].state(),
                'os': 'No detectado',
                'ports': []
            }
            if 'osmatch' in self.nm[host]:
                host_data['os'] = self.nm[host]['osmatch'][0]['name']

            for proto in self.nm[host].all_protocols():
                if proto == 'tcp':
                    for port, state_info in self.nm[host]['tcp'].items():
                        host_data['ports'].append({
                            'port': port,
                            'state': state_info['state'],
                            'service': state_info.get('name', 'Desconocido'),
                            'version': state_info.get('version', 'Desconocido')
                        })
            results.append(host_data)
        return results

    def upload_results(self, results):
        headers = {'Authorization': f'Token {self.token}'}
        data = {
            'target_ip': self.target,
            'scan_type': 'local_full_scan',
            # ¡CRUCIAL! Pasamos 'results' como un objeto Python (NO STRING)
            'results': results, 
            'vulnerabilities': self.analyze_vulnerabilities(results)
        }
        # ¡CRUCIAL! Usamos json=data para que requests envíe el cuerpo como JSON
        # y ponga el Content-Type: application/json correcto.
        response = requests.post(self.api_url, headers=headers, json=data) 
        return response.json()

    def analyze_vulnerabilities(self, results):
        vulnerabilities = []
        port_map = {
            21: 'FTP_OPEN', 22: 'SSH_OPEN', 23: 'TELNET_OPEN',
            80: 'HTTP_OPEN', 445: 'SMB_OPEN'
        }
        for host in results:
            if host.get('ports') and host.get('status') == 'up':
                for port_info in host['ports']:
                    port_num = port_info.get('port')
                    
                    if port_info.get('state') == 'open':
                        vuln_id = port_map.get(port_num)
                        
                        if vuln_id:
                            # Si es un puerto crítico (21, 22, 80, etc.)
                            vuln_data = VULNERABILITY_DEFINITIONS[vuln_id].copy()
                            vuln_data['details'] = f"Host: {host.get('ip')} | Puerto: {port_num} | Servicio: {port_info.get('service')}."
                            vulnerabilities.append(vuln_data)
                        
                        elif port_num not in [53, 443]:
                            # Si es un puerto abierto no estándar (ej. 52869 - uPnP) y NO es seguro/estándar (53, 443)
                            # Se añade una alerta genérica para puertos no mapeados.
                            vuln_data = {
                                'name': f"Puerto no mapeado expuesto (Puerto {port_num})",
                                'description': f"Este puerto no está en la lista de chequeo crítica y está abierto. El servicio es: {port_info.get('service')}.",
                                'danger': 'Puede exponer un servicio interno no intencional o una aplicación de desarrollo.',
                                'solution': 'Investigar el servicio, bloquearlo si no es esencial y aplicar reglas de firewall que solo permitan el acceso a IPs de confianza.',
                                'risk': 'Medio'
                            }
                            vulnerabilities.append(vuln_data)
                            
        return vulnerabilities

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NetAudit Local Scanner")
    parser.add_argument("target", help="IP o rango a escanear (ej. 192.168.1.0/24)")
    
    # Este argumento se ignora o se inyecta en la vista de Django (Paso 3)
    parser.add_argument("--token", required=True, help="Token de API") 
    args = parser.parse_args()
    
    # Lógica para usar el token (será inyectado por la vista de Django)
    token = args.token 

    scanner = LocalScanner(args.target, 'local_full_scan', token)
    results = scanner.scan_network()
    response = scanner.upload_results(results)
    print(response)