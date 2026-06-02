from datetime import timedelta
from urllib.parse import urlparse
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth.views import LoginView
from django.core.paginator import Paginator
from django.db.models import Sum
from django.shortcuts import render, redirect
from django.utils import timezone
from django.contrib.auth.models import User
from django.urls import reverse
from django.conf import settings

from .forms import RegisterForm, StyledAuthForm, StartScanForm, ProfileUpdateForm
from .models import ScanRecord, ScanIssue, BlockedTarget
from .zap_client import ZapClient, ZapClientError


def _build_user_friendly_status(run):
    """Convert raw severity numbers into plain-language status for students/users."""
    if run['high'] > 0:
        return {
            'label': 'Action needed now',
            'tone': 'danger',
            'summary': f"Found {run['high']} high-risk issue(s). Prioritize fixing these first.",
        }
    if run['med'] > 0:
        return {
            'label': 'Needs attention',
            'tone': 'warning',
            'summary': f"No critical issues, but {run['med']} medium issue(s) should be fixed soon.",
        }
    if run['low'] > 0:
        return {
            'label': 'Mostly safe',
            'tone': 'good',
            'summary': f"Only low-risk findings ({run['low']}). Improve hardening when possible.",
        }
    if run['info'] > 0:
        return {
            'label': 'Informational only',
            'tone': 'info',
            'summary': "No vulnerabilities detected. Review informational recommendations.",
        }
    return {
        'label': 'No issues found',
        'tone': 'good',
        'summary': 'Great result. No findings were reported in this scan run.',
    }


def _normalize_domain(value):
    value = (value or '').strip().lower()
    parsed = urlparse(value if '://' in value else f'//{value}')
    domain = (parsed.netloc or parsed.path).split(':')[0].strip()
    if domain.startswith('www.'):
        domain = domain[4:]
    return domain


def _redirect_staff_to_admin(request):
    if request.user.is_staff:
        messages.info(request, 'Admin users should use governance and analytics pages.')
        return redirect('admin_overview')
    return None


def _collect_scan_runs(user, limit=None):
    """Group severity rows into user-facing scan runs (URL + timestamp)."""
    records = ScanRecord.objects.filter(user=user).order_by('-scanned_at', 'target_url', 'severity')

    runs = []
    run_by_key = {}
    for row in records:
        key = (row.target_url, row.scanned_at)
        if key not in run_by_key:
            if limit is not None and len(runs) >= limit:
                break
            run_by_key[key] = {
                'target_url': row.target_url,
                'scanned_at': row.scanned_at,
                'high': 0,
                'med': 0,
                'low': 0,
                'info': 0,
                'total': 0,
                'issues': [],
            }
            runs.append(run_by_key[key])

        run = run_by_key[key]
        severity_field = {
            'HIGH': 'high',
            'MEDIUM': 'med',
            'LOW': 'low',
            'INFO': 'info',
        }.get(row.severity)
        if severity_field:
            run[severity_field] += row.issues_count
        run['total'] += row.issues_count

    run_keys = {(run['target_url'], run['scanned_at']) for run in runs}
    issues = ScanIssue.objects.filter(user=user).order_by('-issue_count', 'issue_name')
    for issue in issues:
        key = (issue.target_url, issue.scanned_at)
        if key not in run_keys:
            continue
        run = run_by_key[key]
        run['issues'].append({
            'severity': issue.severity,
            'issue_name': issue.issue_name,
            'issue_count': issue.issue_count,
        })

    for run in runs:
        status = _build_user_friendly_status(run)
        run['status_label'] = status['label']
        run['status_tone'] = status['tone']
        run['status_summary'] = status['summary']
        run['issue_types_count'] = len(run['issues'])

    return runs

def home(request):
    context = {}
    if request.user.is_authenticated:
        records = ScanRecord.objects.filter(user=request.user)
        latest_scan_time = records.order_by('-scanned_at').values_list('scanned_at', flat=True).first()

        latest_summary = {
            'has_data': False,
            'target_url': '',
            'domain': '',
            'total': 0,
            'high': 0,
            'med': 0,
            'low': 0,
            'info': 0,
            'status_label': 'No scans yet',
            'status_tone': 'info',
            'status_summary': 'Start your first authorized scan to generate a personalized risk summary.',
        }

        if latest_scan_time:
            latest_rows = list(records.filter(scanned_at=latest_scan_time))
            run = {'high': 0, 'med': 0, 'low': 0, 'info': 0}
            target_url = latest_rows[0].target_url if latest_rows else ''
            for row in latest_rows:
                if row.severity == 'HIGH':
                    run['high'] += row.issues_count
                elif row.severity == 'MEDIUM':
                    run['med'] += row.issues_count
                elif row.severity == 'LOW':
                    run['low'] += row.issues_count
                else:
                    run['info'] += row.issues_count

            status = _build_user_friendly_status(run)
            latest_summary.update({
                'has_data': True,
                'target_url': target_url,
                'domain': urlparse(target_url).netloc,
                'total': sum(run.values()),
                'high': run['high'],
                'med': run['med'],
                'low': run['low'],
                'info': run['info'],
                'status_label': status['label'],
                'status_tone': status['tone'],
                'status_summary': status['summary'],
            })

        context['latest_summary'] = latest_summary

    return render(request, 'core/home.html', context)

class UserLoginView(LoginView):
    template_name = 'core/login.html'
    authentication_form = StyledAuthForm

    def form_valid(self, form):
        messages.success(self.request, "Welcome back 👋")
        return super().form_valid(form)

    def get_success_url(self):
        if self.request.user.is_staff:
            return reverse('admin_overview')
        return super().get_success_url()

    def form_invalid(self, form):
        messages.error(self.request, "Login failed. Please check your username/password.")
        return super().form_invalid(form)

def register(request):
    if request.user.is_authenticated:
        if request.user.is_staff:
            return redirect('admin_overview')
        return redirect('dashboard')

    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, "Account created successfully 🎉")
            return redirect('dashboard')
        else:
            messages.error(request, "Please fix the highlighted errors.")
    else:
        form = RegisterForm()

    return render(request, 'core/register.html', {'form': form})

def user_logout(request):
    logout(request)
    messages.info(request, "You have been logged out.")
    return redirect('home')

@login_required
def profile(request):
    redirect_response = _redirect_staff_to_admin(request)
    if redirect_response:
        return redirect_response

    profile_obj = request.user.profile
    if request.method == 'POST':
        form = ProfileUpdateForm(request.POST, instance=profile_obj, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, 'Profile updated successfully.')
            return redirect('profile')
        messages.error(request, 'Please fix the highlighted profile fields.')
    else:
        form = ProfileUpdateForm(instance=profile_obj, user=request.user)

    return render(request, 'core/profile.html', {'form': form})

@login_required
def dashboard(request):
    redirect_response = _redirect_staff_to_admin(request)
    if redirect_response:
        return redirect_response

    records = ScanRecord.objects.filter(user=request.user)
    recent_runs = _collect_scan_runs(request.user, limit=5)

    total_issues = records.aggregate(total=Sum('issues_count'))['total'] or 0
    high = records.filter(severity='HIGH').aggregate(total=Sum('issues_count'))['total'] or 0
    med = records.filter(severity='MEDIUM').aggregate(total=Sum('issues_count'))['total'] or 0
    low = records.filter(severity='LOW').aggregate(total=Sum('issues_count'))['total'] or 0
    info = records.filter(severity='INFO').aggregate(total=Sum('issues_count'))['total'] or 0

    # Trend data (last 7 days) for mini chart
    today = timezone.localdate()
    labels = []
    points = []
    for i in range(6, -1, -1):
        d = today - timedelta(days=i)
        labels.append(d.strftime('%a'))
        # Count unique scan runs (URL + timestamp), not severity rows.
        points.append(
            ScanRecord.objects.filter(user=request.user, scanned_at__date=d)
            .values('target_url', 'scanned_at')
            .distinct()
            .count()
        )

    top_targets = (
        records.values('target_url')
        .annotate(total_issues=Sum('issues_count'))
        .order_by('-total_issues', 'target_url')[:5]
    )

    context = {
        'kpi': {'total': total_issues, 'high': high, 'med': med, 'low': low, 'info': info},
        'recent_runs': recent_runs,
        'trend_labels': labels,
        'trend_points': points,
        'severity_pie_labels': ['High', 'Medium', 'Low', 'Info'],
        'severity_pie_points': [high, med, low, info],
        'target_labels': [item['target_url'] for item in top_targets],
        'target_points': [item['total_issues'] for item in top_targets],
    }
    return render(request, 'core/dashboard.html', context)


@login_required
def scans_history(request):
    redirect_response = _redirect_staff_to_admin(request)
    if redirect_response:
        return redirect_response

    all_runs = _collect_scan_runs(request.user)
    paginator = Paginator(all_runs, 10)
    page_obj = paginator.get_page(request.GET.get('page'))
    return render(request, 'core/scans_history.html', {'page_obj': page_obj})


@login_required
@user_passes_test(lambda u: u.is_staff)
def admin_overview(request):
    records = ScanRecord.objects.all()

    total_users = User.objects.count()
    active_users = User.objects.filter(scan_records__isnull=False).distinct().count()
    total_scan_runs = records.values('user_id', 'target_url', 'scanned_at').distinct().count()
    total_issues = records.aggregate(total=Sum('issues_count'))['total'] or 0

    high = records.filter(severity='HIGH').aggregate(total=Sum('issues_count'))['total'] or 0
    med = records.filter(severity='MEDIUM').aggregate(total=Sum('issues_count'))['total'] or 0
    low = records.filter(severity='LOW').aggregate(total=Sum('issues_count'))['total'] or 0
    info = records.filter(severity='INFO').aggregate(total=Sum('issues_count'))['total'] or 0

    today = timezone.localdate()
    labels = []
    points = []
    for i in range(6, -1, -1):
        d = today - timedelta(days=i)
        labels.append(d.strftime('%a'))
        points.append(
            records.filter(scanned_at__date=d)
            .values('user_id', 'target_url', 'scanned_at')
            .distinct()
            .count()
        )

    top_users = (
        records.values('user__username')
        .annotate(total_issues=Sum('issues_count'))
        .order_by('-total_issues', 'user__username')[:7]
    )

    top_targets = (
        records.values('target_url')
        .annotate(total_issues=Sum('issues_count'))
        .order_by('-total_issues', 'target_url')[:7]
    )

    latest_runs = []
    run_by_key = {}
    for row in records.select_related('user').order_by('-scanned_at', 'user_id', 'target_url', 'severity'):
        key = (row.user_id, row.target_url, row.scanned_at)
        if key not in run_by_key:
            if len(latest_runs) >= 8:
                break
            run_by_key[key] = {
                'username': row.user.username,
                'target_url': row.target_url,
                'scanned_at': row.scanned_at,
                'high': 0,
                'med': 0,
                'low': 0,
                'info': 0,
                'total': 0,
            }
            latest_runs.append(run_by_key[key])

        run = run_by_key[key]
        if row.severity == 'HIGH':
            run['high'] += row.issues_count
        elif row.severity == 'MEDIUM':
            run['med'] += row.issues_count
        elif row.severity == 'LOW':
            run['low'] += row.issues_count
        else:
            run['info'] += row.issues_count
        run['total'] += row.issues_count

    context = {
        'kpi': {
            'total_users': total_users,
            'active_users': active_users,
            'total_runs': total_scan_runs,
            'total_issues': total_issues,
            'high': high,
            'med': med,
            'low': low,
            'info': info,
        },
        'trend_labels': labels,
        'trend_points': points,
        'severity_labels': ['High', 'Medium', 'Low', 'Info'],
        'severity_points': [high, med, low, info],
        'top_user_labels': [item['user__username'] for item in top_users],
        'top_user_points': [item['total_issues'] for item in top_users],
        'top_target_labels': [item['target_url'] for item in top_targets],
        'top_target_points': [item['total_issues'] for item in top_targets],
        'latest_runs': latest_runs,
    }
    return render(request, 'core/admin_overview.html', context)


@login_required
@user_passes_test(lambda u: u.is_staff)
def admin_users(request):
    if request.method == 'POST':
        action = request.POST.get('action')
        user_id = request.POST.get('user_id')
        target_user = User.objects.filter(id=user_id).first()
        if not target_user:
            messages.error(request, 'Selected user was not found.')
            return redirect('admin_users')

        if action == 'toggle_active':
            if target_user == request.user:
                messages.error(request, 'You cannot deactivate your own admin account.')
                return redirect('admin_users')
            target_user.is_active = not target_user.is_active
            target_user.save(update_fields=['is_active'])
            state = 'activated' if target_user.is_active else 'deactivated'
            messages.success(request, f'User {target_user.username} has been {state}.')
            return redirect('admin_users')

    run_counts = {}
    for row in ScanRecord.objects.values('user_id', 'target_url', 'scanned_at').distinct():
        run_counts[row['user_id']] = run_counts.get(row['user_id'], 0) + 1

    issue_totals = {
        row['user_id']: (row['total_issues'] or 0)
        for row in ScanRecord.objects.values('user_id').annotate(total_issues=Sum('issues_count'))
    }

    users = User.objects.all().order_by('-is_superuser', '-is_staff', '-date_joined')
    rows = []
    for user_obj in users:
        rows.append({
            'id': user_obj.id,
            'username': user_obj.username,
            'email': user_obj.email,
            'is_active': user_obj.is_active,
            'is_staff': user_obj.is_staff,
            'is_superuser': user_obj.is_superuser,
            'date_joined': user_obj.date_joined,
            'scan_runs': run_counts.get(user_obj.id, 0),
            'total_issues': issue_totals.get(user_obj.id, 0),
        })

    return render(request, 'core/admin_users.html', {'users': rows})


@login_required
@user_passes_test(lambda u: u.is_staff)
def admin_governance(request):
    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'add_block':
            domain = _normalize_domain(request.POST.get('domain'))
            reason = (request.POST.get('reason') or '').strip()
            if not domain:
                messages.error(request, 'Please provide a valid domain to block.')
                return redirect('admin_governance')

            blocked, created = BlockedTarget.objects.get_or_create(
                domain=domain,
                defaults={'reason': reason, 'created_by': request.user, 'is_active': True},
            )
            if not created:
                blocked.is_active = True
                if reason:
                    blocked.reason = reason
                if not blocked.created_by:
                    blocked.created_by = request.user
                blocked.save()
            messages.success(request, f'{domain} has been added to blocked targets.')
            return redirect('admin_governance')

        if action == 'toggle_block':
            block_id = request.POST.get('block_id')
            blocked = BlockedTarget.objects.filter(id=block_id).first()
            if not blocked:
                messages.error(request, 'Blocked target entry not found.')
                return redirect('admin_governance')
            blocked.is_active = not blocked.is_active
            blocked.save(update_fields=['is_active'])
            state = 'enabled' if blocked.is_active else 'disabled'
            messages.success(request, f'Block rule for {blocked.domain} is now {state}.')
            return redirect('admin_governance')

    recent_runs = []
    run_by_key = {}
    for row in ScanRecord.objects.select_related('user').order_by('-scanned_at', 'user_id', 'target_url', 'severity'):
        key = (row.user_id, row.target_url, row.scanned_at)
        if key not in run_by_key:
            if len(recent_runs) >= 30:
                break
            run_by_key[key] = {
                'username': row.user.username,
                'target_url': row.target_url,
                'scanned_at': row.scanned_at,
                'high': 0,
                'med': 0,
                'low': 0,
                'info': 0,
                'total': 0,
            }
            recent_runs.append(run_by_key[key])

        run = run_by_key[key]
        if row.severity == 'HIGH':
            run['high'] += row.issues_count
        elif row.severity == 'MEDIUM':
            run['med'] += row.issues_count
        elif row.severity == 'LOW':
            run['low'] += row.issues_count
        else:
            run['info'] += row.issues_count
        run['total'] += row.issues_count

    risky_runs = [run for run in recent_runs if run['high'] > 0 or run['med'] > 0][:15]

    top_risky_targets = (
        ScanRecord.objects.filter(severity__in=['HIGH', 'MEDIUM'])
        .values('target_url')
        .annotate(total_risky=Sum('issues_count'))
        .order_by('-total_risky', 'target_url')[:10]
    )

    blocked_targets = BlockedTarget.objects.all().order_by('-is_active', 'domain')

    return render(
        request,
        'core/admin_governance.html',
        {
            'risky_runs': risky_runs,
            'top_risky_targets': top_risky_targets,
            'blocked_targets': blocked_targets,
        },
    )


@login_required
@user_passes_test(lambda u: u.is_staff)
def admin_system(request):
    zap_status = {
        'ok': False,
        'version': None,
        'error': None,
    }
    try:
        zap_status['version'] = ZapClient().get_version()
        zap_status['ok'] = True
    except ZapClientError as exc:
        zap_status['error'] = str(exc)

    context = {
        'zap_status': zap_status,
        'zap_base_url': settings.ZAP_BASE_URL,
        'zap_verify_ssl': settings.ZAP_VERIFY_SSL,
        'blocked_count': BlockedTarget.objects.filter(is_active=True).count(),
        'user_count': User.objects.count(),
        'scan_count': ScanRecord.objects.values('user_id', 'target_url', 'scanned_at').distinct().count(),
    }
    return render(request, 'core/admin_system.html', context)


@login_required
def scan_new(request):
    redirect_response = _redirect_staff_to_admin(request)
    if redirect_response:
        return redirect_response

    form = StartScanForm(request.POST or None)
    scan_result = None

    if request.method == 'POST' and form.is_valid():
        target_url = form.cleaned_data['target_url']
        domain = _normalize_domain(target_url)
        blocked = BlockedTarget.objects.filter(domain=domain, is_active=True).first()
        if blocked:
            reason_text = f" Reason: {blocked.reason}" if blocked.reason else ''
            messages.error(request, f"Scanning is blocked for {domain}.{reason_text}")
            return render(request, 'core/scan_new.html', {'form': form, 'scan_result': scan_result})

        zap_client = ZapClient()

        try:
            result = zap_client.run_scan_and_collect(target_url)
        except ZapClientError as exc:
            messages.error(request, str(exc))
        else:
            scanned_at = timezone.now()
            created_rows = 0

            # Save one database row per severity bucket.
            for severity, count in result['severity_counts'].items():
                if count > 0:
                    ScanRecord.objects.create(
                        user=request.user,
                        target_url=target_url,
                        severity=severity,
                        issues_count=count,
                        scanned_at=scanned_at,
                    )
                    created_rows += 1

            for issue in result.get('issue_types', []):
                if issue['issue_count'] <= 0:
                    continue
                ScanIssue.objects.create(
                    user=request.user,
                    target_url=target_url,
                    severity=issue['severity'],
                    issue_name=issue['issue_name'],
                    issue_count=issue['issue_count'],
                    scanned_at=scanned_at,
                )

            # Keep a scan history record even when no issues were found.
            if created_rows == 0:
                ScanRecord.objects.create(
                    user=request.user,
                    target_url=target_url,
                    severity='INFO',
                    issues_count=0,
                    scanned_at=scanned_at,
                )

            run = {
                'high': result['severity_counts'].get('HIGH', 0),
                'med': result['severity_counts'].get('MEDIUM', 0),
                'low': result['severity_counts'].get('LOW', 0),
                'info': result['severity_counts'].get('INFO', 0),
            }
            status = _build_user_friendly_status(run)
            scan_result = {
                'target_url': target_url,
                'scan_id': result.get('scan_id'),
                'scanned_at': scanned_at,
                'high': run['high'],
                'med': run['med'],
                'low': run['low'],
                'info': run['info'],
                'total': result['total_issues'],
                'status_label': status['label'],
                'status_tone': status['tone'],
                'status_summary': status['summary'],
                'issue_types': result.get('issue_types', []),
            }

            # Reset form after a successful scan submission.
            form = StartScanForm()
            messages.success(
                request,
                f"Scan completed for {target_url}. Total issues found: {result['total_issues']}."
            )

    return render(request, 'core/scan_new.html', {'form': form, 'scan_result': scan_result})
