def nav_active(request):
    path = request.path
    def is_active(prefix):
        return path == prefix or path.startswith(prefix)
    return {
        'nav_is_home': path == '/',
        'nav_is_dashboard': is_active('/dashboard'),
        'nav_is_admin_overview': is_active('/admin-analytics'),
        'nav_is_admin_users': is_active('/admin-users'),
        'nav_is_admin_governance': is_active('/admin-governance'),
        'nav_is_admin_system': is_active('/admin-system'),
        'nav_is_scans': is_active('/scans'),
        'nav_is_scan_new': is_active('/scan/new'),
        'nav_is_profile': is_active('/profile'),
        'nav_is_login': is_active('/login'),
        'nav_is_register': is_active('/register'),
    }
