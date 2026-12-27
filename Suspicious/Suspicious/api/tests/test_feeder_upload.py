"""The feeder uploads through signed links and the backend checks what arrived before the scanner sees it."""
import io
import json
import os
import tempfile
from unittest import mock

from django.contrib.auth.models import Group, User
from knox.models import AuthToken
from rest_framework.test import APIClient, APITestCase

from common.storage.base import StoreError
from common.storage.fake import FakeObjectStore

SID = "Rita-submission-261227"
BUCKET = "suspicious-feeder"
MAIL = f"{SID}/261227101010-ab12/ref.eml"
# the sender names this one: an attached mail is called after its subject
TRAP = "261227101010-ab12/attachments/Paper_submission.eml"
FILES = ["Rita-submission.eml", "261227101010-ab12/ref.eml", "261227101010-ab12/email.json",
         "261227101010-ab12/attachments/x.pdf"]
BASE = f"/api/feeder/submissions/{SID}/"


def client_for(username, group):
    user = User.objects.create_user(username, password="x")
    user.groups.add(Group.objects.get_or_create(name=group)[0])
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Token {AuthToken.objects.create(user)[1]}")
    return client


class FeederUploadTest(APITestCase):
    def setUp(self):
        self.store = FakeObjectStore()
        patch = mock.patch("api.views.feeder_upload.get_store", return_value=self.store)
        patch.start()
        self.addCleanup(patch.stop)
        self.feeder = client_for("feeder", "feeder")

    def upload(self, names=FILES, body=b"x"):
        self.store.ensure_bucket(BUCKET)
        for name in names:
            self.store.put(BUCKET, f"{SID}/{name}", io.BytesIO(body))

    def links(self, files=FILES, base=BASE):
        return self.feeder.post(base + "upload-links/", {"files": files}, format="json")

    def commit(self, files=FILES, **extra):
        body = {"files": files, "reported_by": "rita@corp.example", "reporter_note": "note", **extra}
        return self.feeder.post(BASE + "commit/", body, format="json")

    def status(self):
        with self.store.open(BUCKET, f"{SID}/_status.json") as stream:
            return json.loads(stream.read())

    def test_links_are_one_per_file_under_the_submission(self):
        response = self.links()
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(sorted(response.data["links"]), sorted(FILES))
        self.assertTrue(response.data["links"][FILES[0]].startswith(f"fake://{BUCKET}/{SID}/{FILES[0]}?expires=900"))
        self.assertTrue(self.store.bucket_exists(BUCKET))

    def test_only_the_feeder_account(self):
        for client in (client_for("admin", "Admin"), APIClient()):
            for url in (BASE + "upload-links/", BASE + "commit/"):
                self.assertIn(client.post(url, {"files": FILES}, format="json").status_code, (401, 403))
            self.assertIn(client.get("/api/feeder/storage/").status_code, (401, 403))

    def test_unsafe_names_are_refused(self):
        for files in (["../x"], ["a/../../x"], ["/etc/x"], ["a\\..\\x"], ["_status.json"], ["a\x00b"], [""], [],
                      [1], "a", ["a/./b"], ["a//b"]):
            with self.subTest(files=files):
                self.assertEqual(self.links(files).status_code, 400)
        for sid in ("..", "a%20b", "a..%2F", "ai-models", "rita"):
            with self.subTest(sid=sid):
                self.assertIn(self.links(base=f"/api/feeder/submissions/{sid}/").status_code, (400, 404))

    def test_too_many_files_is_refused_for_good(self):
        response = self.links([f"f{i}" for i in range(10001)])
        self.assertEqual((response.status_code, response.data["code"]), (400, "too_many"))

    def test_commit_writes_the_status_the_scanner_reads(self):
        self.upload()
        response = self.commit()
        self.assertEqual(response.status_code, 200, response.content)
        status = self.status()
        self.assertEqual((status["status"], status["submission_id"], status["reported_by"], status["reporter_note"]),
                         ("todo", SID, "rita@corp.example", "note"))
        self.assertEqual(status["emails_to_analyze"], [MAIL])
        self.assertEqual(status["attachments"], [f"{SID}/261227101010-ab12/attachments/x.pdf"])
        from tasp.cron.prefix_source import PrefixSource
        source = PrefixSource(self.store, BUCKET)
        self.assertEqual(list(source.iter_pending()), [SID])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(source.download_submission(SID, tmp).endswith("Rita-submission.eml"))

    def test_a_committed_submission_takes_nothing_more(self):
        self.upload()
        self.commit()
        for response in (self.links(), self.commit()):
            self.assertEqual((response.status_code, response.data["code"]), (409, "committed"))

    def test_a_missing_file_is_not_committed(self):
        self.upload(FILES[:-1])
        response = self.commit()
        self.assertEqual((response.status_code, response.data["code"]), (400, "missing"))
        with self.assertRaises(StoreError):
            self.status()

    def test_too_much_data_is_not_committed(self):
        self.upload(body=b"x" * 300_000)
        with mock.patch("api.views.feeder_upload._size_limit", return_value=1_000_000):
            response = self.commit()
        self.assertEqual((response.status_code, response.data["code"]), (400, "too_large"))
        self.assertEqual(list(self.store.list(BUCKET, f"{SID}/", True)), [])  # nothing is left behind

    def test_an_oversized_submission_is_refused_before_anything_is_uploaded(self):
        with mock.patch("api.views.feeder_upload._size_limit", return_value=10):
            response = self.feeder.post(BASE + "upload-links/", {"files": FILES, "bytes": 11}, format="json")
        self.assertEqual((response.status_code, response.data["code"]), (400, "too_large"))

    def test_the_size_limit_is_far_above_what_one_report_writes(self):
        from api.views.feeder_upload import _size_limit

        with mock.patch("api.views.feeder_upload.feeder_option", return_value=50):
            self.assertEqual(_size_limit(), 2000 * 1024 * 1024)
        with mock.patch("api.views.feeder_upload.feeder_option", return_value=1):
            self.assertEqual(_size_limit(), 1024 * 1024 * 1024)

    def test_exactly_one_report_wrapper_is_needed(self):
        for files in (FILES[1:], [*FILES, "other-submission.eml"]):
            with self.subTest(files=files):
                self.store = self.store  # same store, nothing committed yet
                self.upload(files)
                response = self.commit(files)
                self.assertEqual((response.status_code, response.data["code"]), (400, "bad_name"))
                self.store.delete_many(BUCKET, [f"{SID}/{name}" for name in files])

    def test_an_attachment_named_like_the_wrapper_is_analyzed_and_hides_nothing(self):
        files = [*FILES, TRAP]
        self.upload(files)
        self.commit(files)
        self.assertIn(f"{SID}/{TRAP}", self.status()["attachments"] + self.status()["emails_to_analyze"])
        from tasp.cron import fetch_emails as fe
        with mock.patch.object(fe, "_init_store", return_value=self.store), \
                mock.patch.object(fe, "MinioEmailService") as processor, tempfile.TemporaryDirectory() as tmp:
            fe._process_prefix_submissions(tmp, BUCKET)
        processor.return_value.process_emails_from_minio_workdir.assert_called_once()
        self.assertEqual(self.status()["status"], "done")

    def test_a_submission_with_no_mail_folder_is_not_marked_done(self):
        files = ["Rita-submission.eml", "loose.txt"]
        self.upload(files)
        self.commit(files)
        from tasp.cron import fetch_emails as fe
        with mock.patch.object(fe, "_init_store", return_value=self.store), \
                mock.patch.object(fe, "MinioEmailService"), tempfile.TemporaryDirectory() as tmp:
            fe._process_prefix_submissions(tmp, BUCKET)
        self.assertEqual(self.status()["status"], "todo")

    def test_the_scanner_takes_only_what_the_commit_saw(self):
        self.upload()
        self.commit()
        # links outlive the commit: a changed file and an added one must not reach the worker
        self.store.put(BUCKET, f"{SID}/{FILES[3]}", io.BytesIO(b"replaced later"))
        self.store.put(BUCKET, f"{SID}/late.bin", io.BytesIO(b"added later"))
        from tasp.cron.prefix_source import PrefixSource
        with tempfile.TemporaryDirectory() as tmp:
            PrefixSource(self.store, BUCKET).download_submission(SID, tmp)
            got = sorted(os.path.relpath(os.path.join(d, n), os.path.join(tmp, SID))
                         for d, _, names in os.walk(tmp) for n in names)
        self.assertEqual(got, sorted(FILES[:3]))

    def test_the_case_archive_of_a_shared_bucket_submission_can_be_downloaded(self):
        import zipfile
        from api.views.downloads import DownloadCaseArchiveView
        self.upload()
        storage = type("Storage", (), {"client": self.store})()
        archive = type("Archive", (), {"bucket_name": SID})()
        handle = DownloadCaseArchiveView()._build_zip_archive(
            storage=storage, case=type("C", (), {"pk": 1})(), archive=archive)
        self.assertEqual(sorted(zipfile.ZipFile(handle).namelist()), sorted(FILES))

    def test_a_store_that_is_down_answers_503(self):
        with mock.patch.object(self.store, "ensure_bucket", side_effect=StoreError("unavailable", "secret-host")):
            response = self.links()
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("secret-host", response.content.decode())

    def test_storage_answers_with_logo_links_and_health(self):
        response = self.feeder.get("/api/feeder/storage/")
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.data["ok"], True)
        self.assertEqual(sorted(response.data["images"]), ["company", "suspicious"])
        with mock.patch.object(self.store, "bucket_exists", side_effect=StoreError("unavailable")):
            response = self.feeder.get("/api/feeder/storage/")
        self.assertEqual((response.data["ok"], response.data["images"]), (False, {}))

    def test_the_feeder_configuration_holds_no_storage_key(self):
        section = {"endpoint": "rustfs:9000", "access_key": "AK-SECRET", "secret_key": "SK-SECRET"}
        with mock.patch("settings.config.get_section",
                        side_effect=lambda name: dict(section) if name == "storage.s3" else {}), \
                mock.patch("api.views.config.feeder_payload", return_value={}):
            response = self.feeder.get("/api/config/feeder/")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.data["storage"]["s3"], {"endpoint": "rustfs:9000"})


class FeederBucketDefaultTest(APITestCase):
    def test_the_shared_bucket_has_a_default(self):
        from common.storage.buckets import feeder_bucket
        from common.storage.layout import resolve_submission_location

        for section, name in (({}, BUCKET), ({"feeder_bucket": ""}, BUCKET), ({"feeder_bucket": "mine"}, "mine")):
            with mock.patch("settings.config.plain_section", return_value=section):
                self.assertEqual(feeder_bucket(), name)
                self.assertEqual(resolve_submission_location(FakeObjectStore(), "s1"), (name, "s1/"))

    def test_a_secret_store_that_is_down_does_not_change_the_bucket(self):
        from common.storage.buckets import feeder_bucket

        with mock.patch("settings.config.plain_section", return_value={"feeder_bucket": "mine"}), \
                mock.patch("settings.config.get_section", side_effect=RuntimeError("vault")):
            self.assertEqual(feeder_bucket(), "mine")

    def test_a_scan_of_an_absent_feeder_bucket_is_quiet(self):
        from tasp.cron import fetch_emails as fe

        with mock.patch.object(fe, "_init_store", return_value=FakeObjectStore()), \
                mock.patch.object(fe.logger, "exception") as error, tempfile.TemporaryDirectory() as tmp:
            fe._process_prefix_submissions(tmp, BUCKET)
        error.assert_not_called()
