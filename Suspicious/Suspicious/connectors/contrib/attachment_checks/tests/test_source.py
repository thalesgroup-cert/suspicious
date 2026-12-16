"""A web upload has no bucket and no <mail_id>/ prefix in the store: its message is read from the submission's tar.gz."""
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from common.storage.fake import FakeObjectStore
from connectors.contrib.attachment_checks import source


class WebUploadEmlTests(SimpleTestCase):
    def _archive(self, files):
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        root = work / "tmpab12.upload"
        (root / "attachments").mkdir(parents=True)
        for name, data in files.items():
            (root / name).write_bytes(data)
        path = shutil.make_archive(str(root), "gztar", root_dir=str(root))
        return SimpleNamespace(bucket_name="", mail=SimpleNamespace(mail_id="tmpab12.upload"),
                               archive=SimpleNamespace(tmp_path=path))

    def _read(self, archive, **kwargs):
        with mock.patch.object(source, "get_store", return_value=FakeObjectStore()):
            return source.read_eml(archive, **kwargs)

    def test_the_message_is_read_from_the_archive(self):
        archive = self._archive({"user_submission.eml": b"wrapper", "260101-ab.eml": b"the mail",
                                 "attachments/inner.eml": b"attached"})
        self.assertEqual(self._read(archive), b"the mail")

    def test_the_size_limit_holds(self):
        self.assertIsNone(self._read(self._archive({"a.eml": b"x" * 100}), max_bytes=10))

    def test_an_unreadable_archive_is_no_message(self):
        archive = self._archive({"a.eml": b"x"})
        Path(archive.archive.tmp_path).write_bytes(b"not a tar")
        self.assertIsNone(self._read(archive))
