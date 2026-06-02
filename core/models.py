from django.db import models
from django.contrib.auth.models import User

class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    bio = models.CharField(max_length=180, blank=True, default='')
    organization = models.CharField(max_length=120, blank=True, default='University of Hail')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Profile({self.user.username})"

class ScanRecord(models.Model):
    """Stores scan findings per user and severity bucket."""
    SEVERITY_CHOICES = [
        ('HIGH', 'High'),
        ('MEDIUM', 'Medium'),
        ('LOW', 'Low'),
        ('INFO', 'Info'),
    ]
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='scan_records')
    target_url = models.URLField()
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    issues_count = models.PositiveIntegerField(default=0)
    scanned_at = models.DateTimeField()

    class Meta:
        ordering = ['-scanned_at']

    def __str__(self):
        return f"{self.user.username} {self.severity} {self.target_url}"


class ScanIssue(models.Model):
    """Stores issue-type breakdown for each scan run."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='scan_issues')
    target_url = models.URLField()
    severity = models.CharField(max_length=10, choices=ScanRecord.SEVERITY_CHOICES)
    issue_name = models.CharField(max_length=255)
    issue_count = models.PositiveIntegerField(default=1)
    scanned_at = models.DateTimeField()

    class Meta:
        ordering = ['-scanned_at', 'severity', '-issue_count', 'issue_name']

    def __str__(self):
        return f"{self.user.username} {self.severity} {self.issue_name} ({self.issue_count})"


class BlockedTarget(models.Model):
    """Admin-managed blocked domains that users are not allowed to scan."""

    domain = models.CharField(max_length=255, unique=True)
    reason = models.CharField(max_length=255, blank=True, default='')
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='blocked_targets')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['domain']

    def __str__(self):
        status = 'active' if self.is_active else 'inactive'
        return f"{self.domain} ({status})"
