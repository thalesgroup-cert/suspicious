"""Settings > Storage: what is shown, and the test of each bucket."""
import threading
import time
from unittest import mock

import requests
from django.contrib.auth.models import User
from rest_framework.test import APITestCase

from common.storage import StoreError
from common.storage.fake import FakeObjectStore
from connectors.delivery import get_state
from settings import storage_status

URL = "/api/settings/storage/"
SECTION = {"endpoint": "rustfs:9000", "public_endpoint": "files.corp.test", "region": "eu", "secure": False,
           "access_key": "AKIA-SECRET", "secret_key": "TOPSECRET", "something_new": "ALSOSECRET"}


class StorageStatusTest(APITestCase):
    def setUp(self):
        self.client.force_authenticate(User.objects.create_superuser("root", "root@corp.test", "x"))
        self.store = FakeObjectStore()
        for target, value in (("settings.storage_status.get_store", self.store),
                              ("settings.storage_status.get_presign_store", self.store),
                              ("settings.storage_status.configured_provider_name", "s3"),
                              ("settings.storage_status.plain_section", SECTION)):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch("settings.storage_status._send", return_value=200)
        self.send = patcher.start()
        self.addCleanup(patcher.stop)

    def results(self):
        response = self.client.post(URL + "test/")
        self.assertEqual(response.status_code, 200)
        return {row["name"]: row for row in response.data["buckets"]}

    def test_only_admins_see_it(self):
        self.client.force_authenticate(User.objects.create_user("analyst", "a@corp.test", "x"))
        self.assertEqual(self.client.get(URL).status_code, 403)
        self.assertEqual(self.client.post(URL + "test/").status_code, 403)

    def test_it_shows_the_store_and_every_bucket_without_any_key(self):
        response = self.client.get(URL)
        self.assertEqual(response.status_code, 200)
        self.assertEqual((response.data["provider"], response.data["endpoint"], response.data["public_address"]),
                         ("s3", "rustfs:9000", "files.corp.test"))
        names = [row["name"] for row in response.data["buckets"]]
        self.assertIn("suspicious-feeder", names)
        self.assertIn("ai-datasets", names)
        self.assertEqual(len(names), 9)
        self.assertNotIn("SECRET", str(response.data))

    def test_it_shows_how_the_store_is_signed_in_to(self):
        response = self.client.get(URL)
        self.assertEqual((response.data["sign_in"], response.data["universe_domain"]), ("keys", ""))
        section = {"universe_domain": "s3nsapis.fr", "service_account_json": "TOPSECRET"}
        with mock.patch.object(storage_status, "configured_provider_name", return_value="gcs"), \
                mock.patch.object(storage_status, "plain_section", return_value=section):
            data = self.client.get(URL).data
        self.assertEqual((data["sign_in"], data["universe_domain"]), ("adc", "s3nsapis.fr"))
        self.assertNotIn("SECRET", str(data))

    def test_tls_given_as_text_is_shown_as_the_store_reads_it(self):
        with mock.patch.object(storage_status, "plain_section", return_value={**SECTION, "secure": "false"}):
            self.assertIs(self.client.get(URL).data["secure"], False)

    def test_the_test_uses_the_settings_of_now_and_checks_the_client_for_links(self):
        with mock.patch.object(storage_status, "reset_store_cache") as reset, \
                mock.patch.object(storage_status, "get_presign_store", side_effect=ValueError("public_secure")):
            data = self.client.post(URL + "test/").data
        reset.assert_called_once()
        self.assertEqual((data["error"].startswith("The storage client could not be set up"), data["buckets"]),
                         (True, []))

    def test_a_working_bucket_is_ok_and_left_empty_and_a_missing_one_is_not_created(self):
        self.store.ensure_bucket("suspicious-feeder")
        rows = self.results()
        self.assertEqual(rows["suspicious-feeder"]["result"], "ok")
        self.assertEqual(rows["mail-previews"]["result"], "missing")
        self.assertEqual(list(self.store.list("suspicious-feeder", "", True)), [])
        self.assertEqual(self.store.list_buckets(), ["suspicious-feeder"])
        self.assertEqual(self.send.call_count, 1)  # the signed upload, for the feeder bucket only

    def test_a_refused_write_is_named_and_the_others_are_still_tested(self):
        self.store.ensure_bucket("suspicious-feeder")
        self.store.ensure_bucket("mail-previews")
        put = self.store.put

        def refuse(bucket, *args, **kwargs):
            if bucket == "suspicious-feeder":
                raise StoreError("access_denied", "key AKIA-SECRET refused")
            return put(bucket, *args, **kwargs)

        self.store.put = refuse
        rows = self.results()
        self.assertEqual((rows["suspicious-feeder"]["result"], rows["suspicious-feeder"]["detail"]),
                         ("failed", "access denied"))
        self.assertEqual(rows["mail-previews"]["result"], "ok")

    def test_a_refused_signed_upload_fails_the_feeder_bucket_and_leaves_nothing(self):
        self.store.ensure_bucket("suspicious-feeder")
        self.send.return_value = 403
        row = self.results()["suspicious-feeder"]
        self.assertEqual((row["result"], row["detail"]), ("failed", "signed upload refused (HTTP 403)"))
        self.assertEqual(list(self.store.list("suspicious-feeder", "", True)), [])

    def test_a_store_that_does_not_answer_is_asked_once(self):
        self.store.bucket_exists = mock.Mock(side_effect=StoreError("unavailable", "timed out"))
        rows = list(self.results().values())
        self.assertEqual(self.store.bucket_exists.call_count, 1)
        self.assertEqual((rows[0]["result"], rows[0]["detail"]), ("failed", "no answer"))
        self.assertEqual({row["result"] for row in rows[1:]}, {"skipped"})

    def test_a_store_that_cannot_be_built_is_reported(self):
        with mock.patch.object(storage_status, "get_store", side_effect=RuntimeError("storage.s3.secret_key")):
            response = self.client.post(URL + "test/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["buckets"], [])
        self.assertIn("could not be set up", response.data["error"])
        self.assertNotIn("secret_key", response.data["error"])

    def test_the_reports_bucket_is_tested_while_its_connector_is_on(self):
        state = get_state("markdown_report")
        state.enabled = True
        state.save(update_fields=["enabled"])
        rows = self.client.get(URL).data["buckets"]
        self.assertIn({"purpose": "Case reports", "name": "suspicious-reports"}, rows)

    def test_a_slow_store_does_not_hold_the_request(self):
        release = threading.Event()
        self.addCleanup(release.set)
        self.store.bucket_exists = lambda bucket: release.wait(30)
        with mock.patch.object(storage_status, "DEADLINE", 0.3):
            started = time.monotonic()
            rows = list(self.results().values())
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual((rows[0]["result"], rows[0]["detail"]), ("failed", "no answer"))
        self.assertEqual({row["result"] for row in rows[1:]}, {"skipped"})

    def test_a_signed_upload_that_hangs_stops_the_test(self):
        self.store.ensure_bucket("suspicious-feeder")
        self.send.side_effect = requests.ConnectTimeout("http://store/x?X-Amz-Signature=abc")
        rows = list(self.results().values())
        self.assertEqual(rows[0]["detail"], "signed upload failed (ConnectTimeout)")
        self.assertEqual({row["result"] for row in rows[1:]}, {"skipped"})

    def test_an_unreadable_ca_file_is_a_failed_row_not_an_error(self):
        self.store.ensure_bucket("suspicious-feeder")
        self.send.side_effect = OSError("Could not find a suitable TLS CA certificate bundle")
        self.assertEqual(self.results()["suspicious-feeder"]["result"], "failed")

    def test_links_that_cannot_be_signed_are_named(self):
        self.store.ensure_bucket("suspicious-feeder")
        self.store.presign_put = mock.Mock(side_effect=StoreError("invalid", "no signing identity"))
        self.assertEqual(self.results()["suspicious-feeder"]["detail"], "upload links cannot be signed")

    def test_a_write_that_reports_an_error_after_saving_leaves_nothing(self):
        self.store.ensure_bucket("mail-previews")
        put = self.store.put

        def save_then_time_out(*args, **kwargs):
            put(*args, **kwargs)
            raise StoreError("unavailable", "read timeout")

        self.store.put = save_then_time_out
        self.store.bucket_exists = lambda bucket: bucket == "mail-previews"
        self.results()
        self.assertEqual(list(self.store.list("mail-previews", "", True)), [])

    def test_a_key_that_cannot_delete_is_told_and_leftovers_do_not_pile_up(self):
        self.store.ensure_bucket("mail-previews")
        self.store.delete = mock.Mock(side_effect=StoreError("access_denied", "no"))
        self.results()
        row = self.results()["mail-previews"]
        self.assertEqual((row["result"], row["detail"]), ("failed", "the test file could not be deleted"))
        self.assertEqual(len(list(self.store.list("mail-previews", "", True))), 1)

    def test_a_secret_store_that_is_down_is_said_on_the_page(self):
        with mock.patch("common.branding.media_bucket", side_effect=RuntimeError("vault sealed")):
            response = self.client.get(URL)
        self.assertEqual(response.status_code, 503)
        self.assertIn("secret store", response.data["error"])

    def test_gcs_shows_its_own_endpoint_and_location(self):
        section = {"api_endpoint": "gcs.corp.test", "location": "europe-west1", "service_account_json": "TOPSECRET"}
        with mock.patch.object(storage_status, "plain_section", return_value=section), \
                mock.patch.object(storage_status, "configured_provider_name", return_value="gcs"):
            data = self.client.get(URL).data
        self.assertEqual((data["endpoint"], data["region"]), ("gcs.corp.test", "europe-west1"))
        self.assertNotIn("SECRET", str(data))
