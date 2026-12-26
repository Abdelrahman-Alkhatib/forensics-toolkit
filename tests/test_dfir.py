import hashlib
import io
import random
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dfir import carve, fat, identify, report, sample  # noqa: E402
from dfir.case import Case  # noqa: E402
from dfir.custody import Custody  # noqa: E402

IMAGE, TRUTH, KNOWN = sample.build()


class Whole(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.temp.name) / "x.img"
        cls.path.write_bytes(IMAGE)
        cls.case = Case(cls.path, KNOWN)
        cls.by = {i["path"]: i for i in cls.case.items}

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def says(self, path, text):
        self.assertTrue(any(text in f["text"] for f in self.by[path]["findings"]), (path, self.by[path]["findings"]))

    def test_every_whole_file_is_identical(self):
        for path, item in self.by.items():
            if item["state"] in ("present", "deleted, recoverable"):
                self.assertEqual(self.case.content[item["id"]], TRUTH[path], path)

    def test_nothing_is_missing(self):
        self.assertEqual({p for p in self.by if "free space" not in p}, {p for p in TRUTH if "carved" not in p})

    def test_deleted_states(self):
        self.assertEqual(self.by["/patients_export.csv"]["state"], "deleted, recoverable")
        self.assertEqual(self.by["/transfer plan.txt"]["state"], "deleted, partly overwritten")

    def test_picture_without_an_entry_is_carved(self):
        found = [i for i in self.case.items if i["state"] == "carved"]
        self.assertEqual([self.case.content[i["id"]] for i in found], [TRUTH["(carved) picture"]])

    def test_findings(self):
        self.says("/Photos/holiday.jpg", "content is a ZIP")
        self.says("/Photos/holiday.jpg", "same content as /patients_export.csv")
        self.says("/Invoice 2211.pdf.exe", "two endings")
        self.says("/Invoice 2211.pdf.exe", "known files")
        self.says("/Reports/Budget request.docm", "macros")
        self.says("/Reports/Meeting notes.txt", "earlier file")
        self.says("/vault.dat", "random")
        for path in ("/Reports/Staff rota November.docx", "/Reports/Opening hours.pdf", "/shopping.txt"):
            self.assertEqual(self.by[path]["findings"], [], path)

    def test_evidence_is_never_changed(self):
        self.assertEqual(self.path.read_bytes(), IMAGE)
        self.assertTrue(self.case.summary()["unchanged"])

    def test_report_escapes_what_it_quotes(self):
        self.case.items[0]["path"] = "/<script>alert(1)</script>"
        page = report.html(self.case)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)


class Damage(unittest.TestCase):
    def test_damaged_images_are_refused_or_read_but_never_hang(self):
        r = random.Random(8)
        for _ in range(120):
            bad = bytearray(IMAGE[:400_000])
            for _ in range(40):
                bad[r.randrange(0, 60_000)] = r.randrange(256)
            try:
                for at in fat.partitions(bytes(bad)):
                    volume = fat.Volume(bytes(bad), at)
                    for e in volume.walk()[:300]:
                        volume.content(e)
            except fat.ImageError:
                pass

    def test_folder_that_contains_itself(self):
        d = sample.Disk()
        inner = d.root.folder("a", "2026-01-01 00:00")
        short, rows = inner.names("loop")
        inner.data += rows + inner.row(short, 0x10, inner.cluster, 0, "2026-01-01 00:00")
        self.assertEqual(len(fat.Volume(d.build()).walk()), 2)

    def test_file_details_survive_damage(self):
        r = random.Random(5)
        for path, data in TRUTH.items():
            for _ in range(60):
                bad = bytearray(data[:r.randint(1, len(data))])
                for _ in range(5):
                    bad[r.randrange(len(bad))] = r.randrange(256)
                identify.details(bytes(bad), path)

    def test_empty_and_text_input(self):
        for data in (b"", b"hello" * 200):
            with self.assertRaises(fat.ImageError):
                fat.partitions(data)

    def test_partition_table(self):
        row = struct.pack("<B3sB3sII", 0, b"\0" * 3, 6, b"\0" * 3, 63, 24576)
        whole = bytes(446) + row + bytes(48) + b"\x55\xaa" + bytes(62 * 512) + IMAGE
        at = fat.partitions(whole)
        self.assertEqual(at, [63 * 512])
        self.assertEqual(len(fat.Volume(whole, at[0]).walk()), len(fat.Volume(IMAGE).walk()))


class Carving(unittest.TestCase):
    def test_broken_files_are_not_reported(self):
        picture = bytearray(sample.png())
        whole = bytes(picture).ljust(20480, b"\0")
        self.assertEqual(len(carve.carve(whole, [(0, len(whole))], 512)), 1)
        picture[200] ^= 1
        broken = bytes(picture).ljust(20480, b"\0")
        self.assertEqual(carve.carve(broken, [(0, len(broken))], 512), [])

    def test_jpeg_pdf_zip_ends(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("a", b"b" * 3000)
        for data, ending in ((sample.exif(sample.JPEG), "jpg"), (TRUTH["/Reports/Opening hours.pdf"], "pdf"), (out.getvalue(), "zip")):
            block = data + b"\0" * 5000
            self.assertEqual([(f["ending"], f["data"]) for f in carve.carve(block, [(0, len(block))], 512)], [(ending, data)])


class Record(unittest.TestCase):
    def test_any_change_is_seen(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.jsonl"
            c = Custody(path)
            for n in range(5):
                c.add("Step", str(n))
            self.assertIsNone(Custody(path).check())
            lines = path.read_text(encoding="utf-8").splitlines()
            path.write_text("\n".join(lines[:2] + lines[3:]), encoding="utf-8")
            self.assertEqual(Custody(path).check(), 3)
            path.write_text("\n".join(lines).replace('"detail": "1"', '"detail": "9"'), encoding="utf-8")
            self.assertEqual(Custody(path).check(), 2)


class Hashes(unittest.TestCase):
    def test_published_values(self):
        self.assertEqual(hashlib.sha256(b"abc").hexdigest()[:16], "ba7816bf8f01cfea")
        self.assertEqual(identify.entropy(bytes(range(256))), 8)


if __name__ == "__main__":
    unittest.main()
