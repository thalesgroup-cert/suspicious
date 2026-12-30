"""LDAP sign-in with the settings of the moment (settings.json or the Settings page), no restart."""
import logging

import ldap
from django_auth_ldap.backend import LDAPBackend
from django_auth_ldap.config import LDAPSearch, LDAPSettings

from profiles.profiles_utils.ldap import connection_options
from settings.config import get_section, plain_section

logger = logging.getLogger("profiles.ldap")


class ConfiguredLDAPBackend(LDAPBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        # Whatever is wrong here, the next backend (local accounts) must still be asked.
        try:
            plain = plain_section("authentication.ldap")  # no secret read unless the directory is set up
            if not plain.get("server_uri") or not plain.get("base_dn"):
                return None
            cfg = get_section("authentication.ldap")
            self.settings = LDAPSettings("AUTH_LDAP_", {
                "SERVER_URI": cfg["server_uri"],
                "BIND_DN": cfg.get("bind_dn") or "",
                "BIND_PASSWORD": cfg.get("bind_password") or "",
                "USER_SEARCH": LDAPSearch(cfg["base_dn"], ldap.SCOPE_SUBTREE, cfg.get("filter") or "(uid=%(user)s)"),
                "USER_ATTR_MAP": {"first_name": "givenName", "last_name": "sn", "email": "mail"},
                "ALWAYS_UPDATE_USER": True,
                "CACHE_TIMEOUT": 0,  # a cached name lookup would outlive a change of server
                "CONNECTION_OPTIONS": connection_options(cfg),
            })
            return super().authenticate(request, username=username, password=password, **kwargs)
        except Exception as exc:  # noqa: BLE001
            logger.error("LDAP sign-in could not be tried (%s)", type(exc).__name__)
            return None
