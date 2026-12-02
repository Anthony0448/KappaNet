import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from zipfile import BadZipFile, ZipFile

import requests
from tqdm import tqdm

from KappaNet import load_data


class LoadDataTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.prep = self.root / "prep"
        self.raw = self.root / "raw"
        for name, value in (("PREPFOLDER_PATH", self.prep), ("RAWFOLDER_PATH", self.raw)):
            setting = patch.object(load_data, name, value)
            setting.start()
            self.addCleanup(setting.stop)
        progress = patch.object(
            load_data,
            "tqdm",
            side_effect=lambda *args, **kwargs: tqdm(*args, **kwargs, disable=True),
        )
        progress.start()
        self.addCleanup(progress.stop)
        output = contextlib.redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def archive_bytes(self, files=None):
        buffer = io.BytesIO()
        if files is None:
            files = {"nested/flows.csv": "Bytes,Label\n1,BENIGN\n", "README.txt": "notes"}
        with ZipFile(buffer, "w") as archive:
            for name, content in files.items():
                archive.writestr(name, content)
        return buffer.getvalue()

    def response(self, content, status=200, content_type="application/zip"):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status_code = status
        response.headers = {"Content-Type": content_type, "Content-Length": str(len(content))}
        response.iter_content.return_value = [content[:10], content[10:]]
        return response

    def test_download_extract_and_repeat_preserve_recordings(self):
        response = self.response(self.archive_bytes())
        with patch.object(load_data.requests, "get", return_value=response) as get:
            load_data.launch_download()
            get.assert_called_once_with(
                load_data.DOWNLOAD_URL,
                headers={"User-Agent": "KappaNet/0.1"},
                stream=True,
                timeout=(30, 120),
            )
            recording = self.raw / "nested/flows.csv"
            self.assertEqual(recording.read_text(), "Bytes,Label\n1,BENIGN\n")
            recording.write_text("local recording")
            load_data.launch_download()
            self.assertEqual(get.call_count, 1)
            self.assertEqual(recording.read_text(), "local recording")
        self.assertFalse((self.raw / "README.txt").exists())
        self.assertFalse(list(self.root.rglob("*.partial")))

    def test_interrupted_download_restarts(self):
        response = self.response(self.archive_bytes())
        response.iter_content.side_effect = requests.ConnectionError("interrupted")
        with patch.object(load_data.requests, "get", return_value=response):
            with self.assertRaises(requests.ConnectionError):
                load_data.download_dataset()
        self.assertFalse((self.prep / "network-intrusion-dataset.zip").exists())
        self.assertTrue((self.prep / "network-intrusion-dataset.zip.partial").exists())
        with patch.object(
            load_data.requests, "get", return_value=self.response(self.archive_bytes())
        ):
            self.assertTrue(load_data.download_dataset().exists())

    def test_invalid_responses_are_not_published(self):
        for response in (
            self.response(b"login", status=403),
            self.response(b"<html>login</html>", content_type="text/html"),
            self.response(b"not a zip"),
        ):
            with self.subTest(response=response):
                with patch.object(load_data.requests, "get", return_value=response):
                    with self.assertRaises((ValueError, BadZipFile)):
                        load_data.download_dataset()
                self.assertFalse((self.prep / "network-intrusion-dataset.zip").exists())

    def test_length_mismatch_is_not_published(self):
        response = self.response(self.archive_bytes())
        response.headers["Content-Length"] = "999999"
        with patch.object(load_data.requests, "get", return_value=response):
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                load_data.download_dataset()
        self.assertFalse((self.prep / "network-intrusion-dataset.zip").exists())

    def test_unsafe_csv_paths_rejected_before_extraction(self):
        archive = self.root / "unsafe.zip"
        archive.write_bytes(self.archive_bytes({"valid.csv": "ok", "../escape.csv": "bad"}))
        with self.assertRaisesRegex(ValueError, "escapes"):
            load_data.extract_dataset(archive)
        self.assertFalse((self.raw / "valid.csv").exists())
        self.assertFalse((self.root / "escape.csv").exists())

    def test_interrupted_extraction_can_restart(self):
        archive = self.root / "valid.zip"
        archive.write_bytes(self.archive_bytes())

        def interrupt(source, output, length):
            output.write(b"partial")
            raise KeyboardInterrupt()

        with patch.object(load_data.shutil, "copyfileobj", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                load_data.extract_dataset(archive)
        self.assertFalse((self.raw / "nested/flows.csv").exists())
        load_data.extract_dataset(archive)
        self.assertEqual((self.raw / "nested/flows.csv").read_text(), "Bytes,Label\n1,BENIGN\n")

    def test_archive_without_csvs(self):
        archive = self.root / "empty.zip"
        archive.write_bytes(self.archive_bytes({"notes.txt": "notes"}))
        with self.assertRaisesRegex(ValueError, "no CSV"):
            load_data.extract_dataset(archive)

    def test_menu_status_and_exit(self):
        with patch("builtins.input", side_effect=["2", "", "x"]):
            load_data.main()

    def test_menu_interruption(self):
        with patch("builtins.input", side_effect=KeyboardInterrupt):
            load_data.main()


if __name__ == "__main__":
    unittest.main()
