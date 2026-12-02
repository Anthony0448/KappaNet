"""Small fixtures for dataset inspection; no external dataset required."""

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from KappaNet.dataset import inspect_dataset, inspect_file, main


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write_csv(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_chunked_counts_samples_and_source_preservation(self):
        path = self.write_csv(
            "flows.csv",
            " Bytes ,Packets, Label \n1,2, BENIGN \ninf,, DoS \n-inf,4,BENIGN\n,5, \n",
        )
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        result = inspect_file(path, chunk_size=1)
        direct = inspect_file(path, chunk_size=100)
        self.assertEqual(result["row_count"], 4)
        self.assertEqual(result["label_counts"], {"BENIGN": 2, "DoS": 1})
        self.assertEqual(result["missing_label_count"], 1)
        self.assertEqual(result["columns"][0]["original_name"], " Bytes ")
        self.assertEqual(result["columns"][0]["name"], "Bytes")
        self.assertEqual(result["columns"][0]["numeric_infinities"], 2)
        self.assertEqual(result["columns"][0]["missing"], 1)
        self.assertEqual(result["columns"][1]["missing"], 1)
        self.assertEqual(result["sample_columns"], ["Bytes", "Packets"])
        self.assertEqual(result["samples"]["non_benign"][0]["label"], "DoS")
        self.assertEqual(len(result["samples"]["benign"]), 2)
        for key in ("row_count", "label_counts", "missing_label_count"):
            self.assertEqual(result[key], direct[key])
        for chunk_column, direct_column in zip(result["columns"], direct["columns"]):
            for key in ("missing", "numeric_infinities"):
                self.assertEqual(chunk_column[key], direct_column[key])
        json.dumps(result, allow_nan=False)
        self.assertEqual(before, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_duplicate_headers_preserve_positions(self):
        path = self.write_csv("duplicates.csv", "Bytes,Bytes, Bytes ,Label\n1,2,3,BENIGN\n")
        result = inspect_file(path)
        self.assertEqual(result["duplicate_original_headers"], ["Bytes"])
        self.assertEqual(result["duplicate_normalized_headers"], ["Bytes"])
        self.assertEqual(result["samples"]["benign"][0]["values"], [1, 2, 3])

    def test_recursive_order_and_inconsistent_columns(self):
        self.write_csv("z.csv", "Bytes,Label\n2,DoS\n")
        self.write_csv("nested/a.CSV", "Packets,Label\n1,BENIGN\n")
        report = inspect_dataset(self.root, workers=1)
        self.assertEqual(Path(report["files"][0]["path"]).name, "a.CSV")
        self.assertEqual(len(report["warnings"]), 1)
        self.assertEqual(report["errors"], [])

    def test_missing_and_ambiguous_labels_are_errors(self):
        self.write_csv("missing.csv", "Bytes,Category\n1,normal\n")
        self.write_csv("ambiguous.csv", "Bytes,Label, label \n1,BENIGN,DoS\n")
        report = inspect_dataset(self.root, workers=1)
        self.assertEqual(len(report["errors"]), 2)
        self.assertEqual(report["files"], [])

    def test_header_only_file(self):
        path = self.write_csv("empty.csv", "Bytes,Label\n")
        result = inspect_file(path)
        self.assertEqual(result["row_count"], 0)
        self.assertEqual(result["label_counts"], {})

    def test_missing_directory_and_csvs(self):
        with self.assertRaisesRegex(ValueError, "does not exist"):
            inspect_dataset(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "no CSV files"):
            inspect_dataset(self.root, workers=1)

    def test_malformed_rows_are_reported(self):
        self.write_csv("broken.csv", "Bytes,Label\n1,BENIGN,unexpected\n")
        report = inspect_dataset(self.root, workers=1)
        self.assertEqual(len(report["errors"]), 1)

    def test_json_matches_terminal_and_cannot_overwrite_csv(self):
        path = self.write_csv("flows.csv", "Bytes,Label\n1,BENIGN\n")
        output = self.root / "report.json"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main([str(self.root), "--output", str(output)])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stdout.getvalue()), json.loads(output.read_text()))
        before = path.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main([str(self.root), "--output", str(path)])
        self.assertEqual(path.read_bytes(), before)

    def test_errors_produce_nonzero_exit(self):
        self.write_csv("flows.csv", "Bytes,Category\n1,normal\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.root)]), 1)

    def test_processes_match_serial_results_including_errors(self):
        self.write_csv("a.csv", "Bytes,Label\n1,BENIGN\n2,DoS\n")
        self.write_csv("b.csv", "Packets,Label\n3,PortScan\n")
        self.write_csv("broken.csv", "Bytes,Category\n4,normal\n")
        serial = inspect_dataset(self.root, chunk_size=1, workers=1)
        parallel = inspect_dataset(self.root, chunk_size=1, workers=2)
        self.assertEqual(serial, parallel)
        self.assertEqual(len(parallel["files"]), 2)
        self.assertEqual(len(parallel["errors"]), 1)
        self.assertEqual(len(parallel["warnings"]), 1)

    def test_sample_limits_across_chunks(self):
        path = self.write_csv(
            "flows.csv",
            "Bytes,Label\n1,BENIGN\n2,BENIGN\n3,\n4,DoS\n5,PortScan\n",
        )
        result = inspect_file(path, chunk_size=1, sample_limit=1)
        self.assertEqual(result["samples"]["benign"], [{"label": "BENIGN", "values": [1]}])
        self.assertEqual(result["samples"]["non_benign"], [{"label": "DoS", "values": [4]}])

    def test_workers_must_be_positive(self):
        with self.assertRaisesRegex(ValueError, "workers"):
            inspect_dataset(self.root, workers=0)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main([str(self.root), "--workers", "0"])


if __name__ == "__main__":
    unittest.main()
