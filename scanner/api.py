from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.authentication import TokenAuthentication
from rest_framework.permissions import IsAuthenticated
from .models import NetworkScan
import json

class UploadResults(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAuthenticated]

    def post(self, request):
        
        
        
        incoming_vulns = request.data.get('vulnerabilities', []) or []
        seen = set()
        deduped = []
        for v in incoming_vulns:
            try:
                name = v.get('name')
                details = v.get('details', '')
            except Exception:
                
                name = str(v)
                details = ''
            key = (name, details)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(v)

        scan = NetworkScan.objects.create(
            user=request.user,
            target_ip=request.data.get('target_ip', 'Local Scan'),
            scan_type=request.data.get('scan_type', 'local_full_scan'), 
            results=request.data.get('results', {}), 
            vulnerabilities=deduped
        )
        return Response({"message": "Resultados subidos", "scan_id": scan.id})
