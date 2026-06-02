from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('login/', views.UserLoginView.as_view(), name='login'),
    path('register/', views.register, name='register'),
    path('logout/', views.user_logout, name='logout'),
    path('profile/', views.profile, name='profile'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('admin-analytics/', views.admin_overview, name='admin_overview'),
    path('admin-users/', views.admin_users, name='admin_users'),
    path('admin-governance/', views.admin_governance, name='admin_governance'),
    path('admin-system/', views.admin_system, name='admin_system'),
    path('scans/', views.scans_history, name='scans_history'),
    path('scan/new/', views.scan_new, name='scan_new'),
]
