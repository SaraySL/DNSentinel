import unittest

from dnsentinel.detector import ALERTA, AVISO, TunnelDetector
from dnsentinel.dnsparse import DnsQuery


class TestDetector(unittest.TestCase):
    def test_normal_traffic_no_alert(self):
        detector = TunnelDetector()
        for name in ["www.google.com", "youtube.com", "api.github.com"]:
            self.assertIsNone(detector.process(DnsQuery(name, 1)))

    def test_high_entropy_txt_query_scores(self):
        detector = TunnelDetector()
        name = "mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dz.tunel.example.com"
        score, reasons = detector.score_query(DnsQuery(name, 16))
        # Entropía alta (2) + etiqueta larga (1) + tipo TXT (1)
        self.assertGreaterEqual(score, 3)
        self.assertTrue(any("entropía" in r for r in reasons))

    def test_many_subdomains_triggers_alert(self):
        detector = TunnelDetector(unique_threshold=10)
        alert = None
        for i in range(12):
            name = f"mfrggzdfmztwq2lknnw{i:03d}xe43uov3ho6dz.tunel.example.com"
            result = detector.process(DnsQuery(name, 16))
            alert = alert or result
        self.assertIsNotNone(alert)
        self.assertEqual(alert.domain, "example.com")

    def test_escalates_to_critical(self):
        # Al principio es un AVISO, pero según se acumulan subdominios sube a ALERTA
        detector = TunnelDetector(unique_threshold=5, alert_score=3)
        levels = []
        for i in range(8):
            name = f"mfrggzdfmztwq2lknnw{i:03d}xe43uov3ho6dz.tunel.example.com"
            alert = detector.process(DnsQuery(name, 16))
            if alert:
                levels.append(alert.level)
        self.assertEqual(levels[0], AVISO)
        self.assertIn(ALERTA, levels)

    def test_same_domain_does_not_spam(self):
        # No avisa en cada consulta: como mucho una vez por nivel (AVISO y luego ALERTA)
        detector = TunnelDetector(unique_threshold=3)
        alerts = []
        for i in range(10):
            name = f"abcdefghijklmnopqrstuvwxyz{i:03d}aaa.tunel.example.com"
            a = detector.process(DnsQuery(name, 16))
            if a:
                alerts.append(a)
        self.assertLessEqual(len(alerts), 2)
        self.assertEqual(len(alerts), len({a.level for a in alerts}))

    def test_ignores_reverse_dns(self):
        detector = TunnelDetector()
        self.assertIsNone(detector.process(DnsQuery("1.0.168.192.in-addr.arpa", 12)))


if __name__ == "__main__":
    unittest.main()
