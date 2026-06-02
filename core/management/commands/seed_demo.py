from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from django.utils import timezone
from datetime import timedelta
import random

from core.models import ScanRecord

class Command(BaseCommand):
    help = "Seed demo users + scan records for WebShield Analyzer dashboard"

    def handle(self, *args, **options):
        # Create a demo user (if not exists)
        demo_username = "student"
        demo_email = "student@uoh.edu.sa"
        user, created = User.objects.get_or_create(
            username=demo_username,
            defaults={
                "email": demo_email,
                "first_name": "Noura",
                "last_name": "Alshammari",
            }
        )
        if created:
            user.set_password("Student@12345")
            user.save()
            self.stdout.write(self.style.SUCCESS("Created demo user: student / Student@12345"))
        else:
            self.stdout.write(self.style.WARNING("Demo user already exists: student"))

        # Seed scan records for the demo user
        if ScanRecord.objects.filter(user=user).exists():
            self.stdout.write(self.style.WARNING("Scan records already exist for demo user. Skipping."))
            return

        severities = ["HIGH", "MEDIUM", "LOW", "INFO"]
        urls = [
            "https://uoh.edu.sa",
            "https://hail.gov.sa",
            "https://example.com",
            "https://owasp.org",
            "https://juice-shop.herokuapp.com",
        ]

        now = timezone.now()
        records = []
        for i in range(18):
            sev = random.choices(severities, weights=[2, 3, 4, 2])[0]
            issues = {
                "HIGH": random.randint(1, 6),
                "MEDIUM": random.randint(2, 10),
                "LOW": random.randint(3, 14),
                "INFO": random.randint(1, 8),
            }[sev]
            rec = ScanRecord(
                user=user,
                target_url=random.choice(urls),
                severity=sev,
                issues_count=issues,
                scanned_at=now - timedelta(hours=random.randint(1, 120)),
            )
            records.append(rec)

        ScanRecord.objects.bulk_create(records)
        self.stdout.write(self.style.SUCCESS(f"Seeded {len(records)} scan records for demo dashboard."))
