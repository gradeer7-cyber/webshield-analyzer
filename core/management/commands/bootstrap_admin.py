from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Create/update default admin user from environment-backed settings.'

    def add_arguments(self, parser):
        parser.add_argument('--username', help='Override admin username')
        parser.add_argument('--email', help='Override admin email')
        parser.add_argument('--password', help='Override admin password')
        parser.add_argument(
            '--reset-password',
            action='store_true',
            help='Force update password even if user already exists',
        )

    def handle(self, *args, **options):
        username = (options.get('username') or settings.DEFAULT_ADMIN_USERNAME or '').strip()
        email = (options.get('email') or settings.DEFAULT_ADMIN_EMAIL or '').strip()
        password = options.get('password') or settings.DEFAULT_ADMIN_PASSWORD
        reset_password = options.get('reset_password', False)

        if not username:
            raise CommandError('Admin username is required. Set DEFAULT_ADMIN_USERNAME or pass --username.')

        if not password:
            raise CommandError(
                'Admin password is required. Set DEFAULT_ADMIN_PASSWORD in .env or pass --password.'
            )

        UserModel = get_user_model()
        user, created = UserModel.objects.get_or_create(
            username=username,
            defaults={
                'email': email,
                'is_staff': True,
                'is_superuser': True,
                'is_active': True,
            },
        )

        changed_fields = []
        if email and user.email != email:
            user.email = email
            changed_fields.append('email')
        if not user.is_staff:
            user.is_staff = True
            changed_fields.append('is_staff')
        if not user.is_superuser:
            user.is_superuser = True
            changed_fields.append('is_superuser')
        if not user.is_active:
            user.is_active = True
            changed_fields.append('is_active')

        if created or reset_password:
            user.set_password(password)
            changed_fields.append('password')

        if changed_fields:
            user.save()

        if created:
            self.stdout.write(self.style.SUCCESS(f"Created admin user '{username}'."))
        else:
            self.stdout.write(self.style.SUCCESS(f"Admin user '{username}' already exists; ensured required flags."))

        if created or reset_password:
            self.stdout.write(self.style.SUCCESS('Password set/updated from provided value.'))
        else:
            self.stdout.write('Password unchanged. Use --reset-password to update it.')
