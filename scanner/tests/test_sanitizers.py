import json
from django.test import TestCase
from scanner.views import _sanitize_results, _dedupe_vulns

class SanitizersTestCase(TestCase):
    def test_sanitize_single_host_dict(self):
        single = {'ip': '10.0.0.1', 'status': 'up', 'os': 'Linux', 'ports': [{'port': 80, 'state': 'open', 'service': 'http'}]}
        out = _sanitize_results(single)
        self.assertIsInstance(out, list)
        self.assertEqual(len(out), 1)
        host = out[0]
        self.assertEqual(host['ip'], '10.0.0.1')
        self.assertEqual(host['status'], 'up')
        self.assertEqual(len(host['ports']), 1)

    def test_sanitize_dedup_ports_and_fill_na(self):
        hosts = [
            {'ip': '10.0.0.2', 'status': 'up', 'os': None, 'ports': [
                {'port': 22, 'state': 'open', 'service': 'ssh'},
                {'port': 22, 'state': 'open', 'service': 'ssh', 'version': 'OpenSSH'},
                {'port': None, 'state': 'closed'}
            ]}
        ]
        out = _sanitize_results(hosts)
        self.assertEqual(len(out), 1)
        h = out[0]
        # os should be 'N/A' when None
        self.assertEqual(h['os'], 'N/A')
        # ports should be deduplicated (only port 22 kept)
        self.assertEqual(len(h['ports']), 1)
        p = h['ports'][0]
        self.assertEqual(p['port'], 22)
        self.assertEqual(p['service'], 'ssh')
        self.assertIn('state', p)

    def test_dedupe_vulns(self):
        vulns = [
            {'name': 'V1', 'details': 'd1'},
            {'name': 'V1', 'details': 'd1'},
            {'name': 'V1', 'details': 'd2'},
            {'name': 'V2'}
        ]
        out = _dedupe_vulns(vulns)
        # Expect V1(d1), V1(d2), V2 => 3 entries preserving order of first occurrence
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0]['details'], 'd1')
        self.assertEqual(out[1]['details'], 'd2')

    def test_sanitize_from_json_string(self):
        json_str = json.dumps([{'ip': '1.2.3.4', 'status': 'up', 'ports': [{'port': 443, 'state': 'open'}]}])
        # Simulate that code passes the parsed json already, but ensure helper accepts list
        parsed = json.loads(json_str)
        out = _sanitize_results(parsed)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]['ip'], '1.2.3.4')
