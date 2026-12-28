"""publish.py with a key made here and small made-up apps: python3 tests/test_publish.py"""
import base64, contextlib, io, json, os, plistlib, sys, tempfile, unittest, zipfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import publish

class Publish(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        publish.KEY = base64.b64encode(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup); self.addCleanup(os.chdir, os.getcwd()); os.chdir(folder.name)
        for name in ("previous", "queue", "dist"): Path(name).mkdir()
        Path("INSTALL.md").write_text("install")
        for name, v in (("Home", "1.0"), ("Fridge", "1.2.1"), ("Vacuum", "1.1")): self.app("previous", name, v)
        payload = json.dumps([publish.inspect(Path("previous", n + ".zip"), n) for n in publish.FIRST]).encode()
        Path("previous/catalog.json").write_text(json.dumps({"payload": base64.b64encode(payload).decode(), "signature": base64.b64encode(self.key.sign(payload)).decode()}))
    def app(self, where, name, version, build=None):
        bundle = ("Garden Home" if name == "Home" else name) + ".app/Contents/"
        with zipfile.ZipFile(Path(where, name + ".zip"), "w") as z:
            z.writestr(bundle + "MacOS/" + name, "x")
            z.writestr(bundle + "Info.plist", plistlib.dumps({"CFBundleIdentifier": publish.IDS[name], "CFBundleExecutable": name, "CFBundleShortVersionString": version, "CFBundleVersion": str(build or publish.version(version))}))
            if name == "Home": z.writestr(bundle + "Resources/publisher.txt", publish.KEY)
    def run_once(self):
        os.environ["CATALOG_KEY"] = base64.b64encode(self.key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode()
        with contextlib.redirect_stdout(io.StringIO()): publish.main()
        c = json.loads(Path("dist/catalog.json").read_text())
        for data, mark in (("payload", "signature"), ("apps", "appsSignature")): self.key.public_key().verify(base64.b64decode(c[mark]), base64.b64decode(c[data]))
        names = lambda k: [(p["name"], p["version"]) for p in json.loads(base64.b64decode(c[k]))]
        return names("payload"), names("apps"), Path("changes").read_text(), sorted(p.name for p in Path("dist").glob("*.zip"))
    def next_release(self):
        for p in Path("previous").iterdir(): p.unlink()
        for p in Path("dist").iterdir(): p.rename(Path("previous", p.name))
    OLD = [("Home", "1.0"), ("Fridge", "1.2.1"), ("Vacuum", "1.1")]
    def test_without_a_new_app_nothing_changes(self):
        self.assertEqual(self.run_once(), (self.OLD, self.OLD, "", ["Fridge.zip", "Home.zip", "Vacuum.zip"]))
    def test_first_version_then_the_next(self):
        self.app("queue", "Toilet", "1.0.0")
        first, apps, changes, zips = self.run_once()
        self.assertEqual((first, apps[-1], changes, len(zips)), (self.OLD, ("Toilet", "1.0.0"), "Toilet 1.0.0", 4))
        self.next_release()
        self.assertEqual(self.run_once()[2], "")
        self.next_release()
        self.app("queue", "Toilet", "1.0.1"); self.app("queue", "Home", "1.1")
        first, apps, changes, _ = self.run_once()
        self.assertEqual((first[0], apps[-1], changes), (("Home", "1.1"), ("Toilet", "1.0.1"), "Home 1.1\nToilet 1.0.1"))
    def test_what_is_refused(self):
        self.app("queue", "Toilet", "1.0.0", build=7)
        with self.assertRaisesRegex(ValueError, "Build number"): self.run_once()
        self.app("queue", "Toilet", "1.0.0"); self.app("previous", "Toilet", "1.0.0")
        with self.assertRaisesRegex(ValueError, "Unsigned ZIP"): self.run_once()
        Path("previous/Toilet.zip").unlink(); self.run_once(); self.next_release()
        self.app("previous", "Toilet", "1.0.0", build=1000000); Path("previous/Toilet.zip").write_bytes(Path("previous/Toilet.zip").read_bytes() + b"x")
        with self.assertRaisesRegex(ValueError, "differs"): self.run_once()
if __name__ == "__main__": unittest.main()
