from django.test import TestCase
from django.utils import timezone

from website.models import User, Organization, Project, SecurityIncident


class SecurityIncidentModelTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(
            username="testuser",
            email="test@example.com",
            password="testpass123"
        )
        self.org = Organization.objects.create(
            name="Test Org",
            slug="test-org"
        )
        self.project = Project.objects.create(
            name="Test Project",
            organization=self.org
        )

    def test_create_security_incident(self):
        incident = SecurityIncident.objects.create(
            title="SQL Injection Vulnerability",
            description="Found SQL injection in login endpoint",
            severity="high",
            status="open",
            reported_by=self.user,
            project=self.project
        )
        self.assertEqual(incident.title, "SQL Injection Vulnerability")
        self.assertEqual(incident.severity, "high")
        self.assertEqual(incident.status, "open")
        self.assertIsNotNone(incident.created_at)

    def test_security_incident_str(self):
        incident = SecurityIncident.objects.create(
            title="XSS Vulnerability",
            description="Cross-site scripting in comment field",
            severity="medium",
            status="investigating",
            reported_by=self.user,
            project=self.project
        )
        self.assertIn("XSS Vulnerability", str(incident))

    def test_security_incident_status_choices(self):
        valid_statuses = ["open", "investigating", "resolved", "closed"]
        for status_value in valid_statuses:
            incident = SecurityIncident.objects.create(
                title=f"Test Incident {status_value}",
                description="Test description",
                severity="low",
                status=status_value,
                reported_by=self.user,
                project=self.project
            )
            self.assertEqual(incident.status, status_value)

    def test_security_incident_severity_choices(self):
        valid_severities = ["critical", "high", "medium", "low", "info"]
        for severity_value in valid_severities:
            incident = SecurityIncident.objects.create(
                title=f"Test {severity_value}",
                description="Test description",
                severity=severity_value,
                status="open",
                reported_by=self.user,
                project=self.project
            )
            self.assertEqual(incident.severity, severity_value)