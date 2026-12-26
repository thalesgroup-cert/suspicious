import logging

try:
    import ldap
    import ldap.filter
except ImportError:
    ldap = None  # type: ignore[assignment]
from django.contrib.auth.models import Group
from profiles.email_identity import normalize_email
from profiles.models import CISOProfile, UserProfile
from suspicious.ca_file import ca_file
from django.contrib.auth import get_user_model

logger = logging.getLogger("profiles.ldap")


def connection_options(cfg: dict) -> dict:
    """Per-connection options, so that a change applies to the next connection. Order matters: NEWCTX is last."""
    verify = str(cfg.get("verify_ssl", True)).lower() not in ("false", "0", "no")
    if not verify:
        logger.warning("LDAP TLS verification is off: the bind password is exposed to an interceptor.")
    options = {ldap.OPT_NETWORK_TIMEOUT: 5, ldap.OPT_TIMEOUT: 10,
               ldap.OPT_X_TLS_REQUIRE_CERT: ldap.OPT_X_TLS_DEMAND if verify else ldap.OPT_X_TLS_NEVER}
    if cfg.get("ca_certificate"):
        options[ldap.OPT_X_TLS_CACERTFILE] = ca_file(cfg["ca_certificate"])
    options[ldap.OPT_X_TLS_NEWCTX] = 0
    return options


def _ldap_config() -> dict:
    from settings.config import get_section
    return get_section("authentication.ldap")


# Django auth group names that also carry real RBAC meaning (api/permissions,
# the role permissions in profiles/roles.py, and (on this branch specifically)
# tasp/views.py's is_admin_or_cert()/TaspService and
# tasp/templatetags/utils.py, which all treat "Champions" as elevated
# alongside Admin/CERT). LDAP-derived attribute values (title/
# businessCategory) must never be allowed to silently join one of these,
# see add_user_to_group.
RESERVED_GROUP_NAMES = {"Admin", "CERT", "CISO", "Champions", "BlocklistReader"}

CISO = {
    "CISO",
    "RSSI",
    "Responsable de la Seguridad de la Información",
    "Responsable de la Sécurité des Systèmes d'Information",
    "Chief Information Security Officer",
}
REGION_DICT = {
    "LATAM": ["AR", "BO", "BR", "CL", "CO", "MX", "PE", "UY", "VE"],
    "NORAM": ["BS", "CA", "CR", "DO", "GT", "HN", "HT", "JM", "MX", "NI", "PA", "PR", "SV", "US"],
    "EMEA": ["AE", "AT", "AZ", "BE", "BG", "BH", "CM", "CI", "CZ", "DE", "DZ", "DK", "EE", "EG", "ES", "ET", "FI", "FR",
                "GB", "GR", "HK", "HU", "IE", "IL", "IQ", "IT", "JO", "KE", "KW", "KZ", "LB", "LT", "LU", "LV", "MA", "MD", "MK",
                "MT", "MY", "NG", "NL", "NO", "OM", "PK", "PL", "PT", "QA", "RO", "RS", "RU", "SA", "SE", "SG", "SI", "SK", "SN",
                "SY", "TD", "TN", "TR", "UA", "UG", "UZ", "ZA"],
    "APAC": ["AU", "CN", "HK", "ID", "IN", "JP", "KR", "MY", "NZ", "PH", "SG", "TH", "TW", "VN"]
}


class Ldap:


    def initialize_ldap(self):
        """
        Initializes and returns an LDAP server connection.

        This method sets the required TLS options, initializes an LDAP server connection,
        and performs a simple bind operation using the provided bind DN and password.

        Returns:
            ldap_server (ldap.LDAPObject): The initialized LDAP server connection.

        Raises:
            LDAPError: If there is an error while binding to the LDAP server.

        """
        ldap_config = _ldap_config()
        if not ldap_config.get("server_uri"):  # libldap would pick a default server and send it the password
            raise ldap.SERVER_DOWN("no LDAP server is set")
        try:
            ldap_server = ldap.initialize(ldap_config["server_uri"])
            for option, value in connection_options(ldap_config).items():
                ldap_server.set_option(option, value)
            ldap_server.simple_bind_s(ldap_config.get("bind_dn") or "", ldap_config.get("bind_password") or "")
            return ldap_server
        except ldap.LDAPError as e:
            logger.error(f"Error while binding to the LDAP server: {e}")
            raise

    @staticmethod
    def get_search_results(instance, ldap_server):
        """
        Get search results from the LDAP server.

        Args:
            instance: The instance of the user.
            ldap_server: The initialized LDAP server.

        Returns:
            search_results: The search results from the LDAP server.
        """
        try:
            # The directory is searched by the person's canonical email, through the domain aliases: an SSO account is named by
            # an employee id, and a mail-feeder account by whichever address the person wrote from. The username is the
            # fallback for an account with no email. Either can be attacker/IdP-controlled (e.g. OIDC
            # preferred_username); escape it so LDAP metacharacters can't widen or restructure the search filter.
            email = instance.email if isinstance(instance.email, str) and instance.email.strip() else instance.username
            safe_username = ldap.filter.escape_filter_chars(normalize_email(email))
            search_results = ldap_server.search_s(_ldap_config().get("base_dn"), ldap.SCOPE_SUBTREE,
                                                  f'(&(mail={safe_username})(Tpresent=true)(!(ou=admin))(!(TpreferredFirstName=Test)))',
                                                  ['mail', 'title', 'businessCategory', 'c'])
        except Exception as e:
            logger.error(f"LDAP search failed for user {instance.username!r}: {e}")
            search_results = None
        return search_results

    @staticmethod
    def directory_uids(address):
        """The ``uid`` values of the directory entries whose mail is ``address`` (through the domain aliases), or None when the
        directory cannot be searched. Read-only; used by merge_duplicate_users --check-directory."""
        try:
            server = Ldap().initialize_ldap()
            try:
                found = server.search_s(_ldap_config().get("base_dn"), ldap.SCOPE_SUBTREE,
                                        f"(mail={ldap.filter.escape_filter_chars(normalize_email(address))})", ["uid"])
            finally:
                server.unbind_s()
        except Exception as e:  # noqa: BLE001
            logger.warning("directory uid lookup failed for %r: %s", address, e)
            return None
        uids = []
        for _dn, attrs in found or []:
            for value in (attrs or {}).get("uid", []):
                uids.append(value.decode() if isinstance(value, bytes) else str(value))
        return uids

    @staticmethod
    def process_search_results(instance, search_results):
        """
        Process the search results and create user profiles.

        Args:
            instance: The instance of the user.
            search_results: The search results from the LDAP server.

        Returns:
            None
        """
        ciso_found = False
        if search_results:
            try:
                for title in CISO:
                    if title in search_results[0][1]['title'][0].decode('utf-8'):
                        ciso_found = True
                        break
                if ciso_found:
                    Ldap.create_ciso_profile(instance, search_results)
                else:
                    Ldap.create_user_profile(instance, search_results)
            except Exception as e:
                logger.error(f"Failed to process LDAP search results for user {instance.username!r}: {e}")

    @staticmethod
    def create_ciso_profile(instance, search_results):
        """
        Creates a CISO profile for the given instance.

        Args:
            instance: The instance of the user.
            search_results: The search results from the LDAP server.

        Returns:
            None
        """
        ciso_profile, _ = CISOProfile.objects.get_or_create(user=instance)
        ciso_profile.gbu = search_results[0][1]['businessCategory'][0].decode('utf-8')
        ciso_profile.function = search_results[0][1]['title'][0].decode('utf-8')
        ciso_profile.country = search_results[0][1]['c'][0].decode('utf-8')
        for region in REGION_DICT:
            if search_results[0][1]['c'][0].decode('utf-8') in REGION_DICT[region]:
                ciso_profile.region = region
                break
        ciso_profile.save()
        Ldap.add_user_to_group(instance, ciso_profile.country)
        Ldap.add_user_to_group(instance, ciso_profile.region)
        Ldap.add_user_to_group(instance, ciso_profile.gbu)

    @staticmethod
    def create_user_profile(instance, search_results):
        """
        Creates a user profile for the given instance.

        Args:
            instance: The instance of the user.
            search_results: The search results from the LDAP server.

        Returns:
            None
        """
        user_profile, _ = UserProfile.objects.get_or_create(user=instance)
        user_profile.gbu = search_results[0][1]['businessCategory'][0].decode('utf-8')
        user_profile.function = search_results[0][1]['title'][0].decode('utf-8')
        user_profile.country = search_results[0][1]['c'][0].decode('utf-8')
        for region in REGION_DICT:
            if search_results[0][1]['c'][0].decode('utf-8') in REGION_DICT[region]:
                user_profile.region = region
                break
        user_profile.save()
        Ldap.add_user_to_group(instance, user_profile.country)
        Ldap.add_user_to_group(instance, user_profile.region)
        Ldap.add_user_to_group(instance, user_profile.gbu)

    @staticmethod
    def create_user(instance):
        """
        Creates a user profile for the given instance.

        Args:
            instance: The instance of the user.

        Returns:
            None
        """
        if not _ldap_config().get("server_uri"):
            return
        searched_user = get_user_model().objects.filter(username=instance.username)
        if instance.username == 'AdminCert':
            return
        if instance.username == 'suspicious@cert.local':
            return
        elif searched_user:
            ldap_server = Ldap().initialize_ldap()
            search_results = Ldap.get_search_results(instance, ldap_server)
            Ldap.process_search_results(instance, search_results)
            ldap_server.unbind_s()

    @staticmethod
    def add_user_to_group(user, group_name):
        if group_name in RESERVED_GROUP_NAMES:
            logger.warning(
                "Refusing to add user %r to LDAP-derived group %r: name collides "
                "with a reserved RBAC group.", user.username, group_name,
            )
            return
        group, _ = Group.objects.get_or_create(name=group_name)
        user.groups.add(group)
