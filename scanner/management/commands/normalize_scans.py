from django.core.management.base import BaseCommand
from scanner.models import NetworkScan
import json

class Command(BaseCommand):
    help = 'Normalize NetworkScan.results and vulnerabilities fields: parse JSON strings into proper Python structures.'

    def handle(self, *args, **options):
        scans = NetworkScan.objects.all()
        total = scans.count()
        fixed = 0
        errors = 0
        for scan in scans:
            changed = False
            # Normalize results
            try:
                if isinstance(scan.results, str):
                    parsed = json.loads(scan.results)
                    scan.results = parsed
                    changed = True
            except Exception as e:
                self.stderr.write(f"Failed to parse results for scan {scan.id}: {e}")
                errors += 1

            # Normalize vulnerabilities
            try:
                if isinstance(scan.vulnerabilities, str):
                    parsed = json.loads(scan.vulnerabilities)
                    scan.vulnerabilities = parsed
                    changed = True
            except Exception as e:
                self.stderr.write(f"Failed to parse vulnerabilities for scan {scan.id}: {e}")
                errors += 1

            if changed:
                try:
                    scan.save()
                    fixed += 1
                except Exception as e:
                    self.stderr.write(f"Failed to save scan {scan.id}: {e}")
                    errors += 1

        self.stdout.write(self.style.SUCCESS(f"Processed {total} scans. Fixed: {fixed}. Errors: {errors}"))
