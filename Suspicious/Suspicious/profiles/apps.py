from django.apps import AppConfig

class ProfilesConfig(AppConfig):
    name = 'profiles'
    
    default_auto_field = 'django.db.models.BigAutoField'
    
    verbose_name = "Profiles"

    def ready(self):
        from django.db.models.signals import post_migrate

        from . import signals  # noqa: F401

        post_migrate.connect(_grant_role_permissions, sender=self, dispatch_uid="profiles_grant_role_permissions")


def _grant_role_permissions(sender, using="default", **kwargs):
    """After every migrate: make sure the permissions exist, then give the role groups theirs."""
    from django.contrib.auth.management import create_permissions

    from .roles import sync_role_permissions

    create_permissions(sender, verbosity=0, using=using)
    sync_role_permissions()
