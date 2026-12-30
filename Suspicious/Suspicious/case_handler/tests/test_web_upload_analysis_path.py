"""A web upload's analyzers run later, in the Celery worker: the path they are given must still open there."""
import os
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase, TestCase

from case_handler.case_utils.case_handler import CaseHandler
from cortex_job.cortex_utils.cortex_and_job_management import CortexJob


class FileDataValueTests(SimpleTestCase):
    def test_an_absolute_path_is_kept(self):
        data = SimpleNamespace(tmp_path="/app/case/s/m/attachments/0_invoice.zip")
        self.assertEqual(CortexJob.get_data_value(data, "file"), "/app/case/s/m/attachments/0_invoice.zip")

    def test_a_path_relative_to_tmp_gets_the_prefix(self):
        data = SimpleNamespace(tmp_path="emailAnalysis/s/m/a.zip")
        self.assertEqual(CortexJob.get_data_value(data, "file"), "/tmp/emailAnalysis/s/m/a.zip")


class DirectUploadPathTests(TestCase):
    def test_the_file_outlives_the_upload_temp_file(self):
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        temp = work / "tmpab12.upload.zip"
        temp.write_bytes(b"PK\x05\x06" + bytes(18))
        upload = SimpleNamespace(name="direct.zip", temporary_file_path=lambda: str(temp))
        handler = CaseHandler(None, SimpleNamespace(cleaned_data={"file": upload}), None, None,
                              base_case_path=work / "case")

        with mock.patch.object(handler, "_launch_analysis"):
            file_inst, _, _, _ = handler._handle_file_form(False)
        temp.unlink()  # Django removes it when the request ends

        value = CortexJob.get_data_value(file_inst, "file")
        self.assertTrue(os.path.isfile(value), value)
        self.assertTrue(value.startswith(str(work / "case")), value)
        self.assertEqual((file_inst.file_path.name, file_inst.filetype), ("direct.zip", "zip"))
