"""Combine signed previous state with the newest queued version of each app."""
import base64
import hashlib
import json
import os
import plistlib
import re
import shutil
import zipfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

KEY = "4XprO4Rlun8vr4M0OOvztb2+hc4fQwv4+9E/rBj0c18="
IDS = {"Home":"local.garden.home", "Fridge":"local.garden.fridge", "Vacuum":"local.garden.capture-sorter", "Toilet":"garden.toilet"}
# Home 1.0 reads only "payload" and refuses the whole list over an app it does not know.
FIRST = ("Home", "Fridge", "Vacuum")
def require(ok, message):
    if not ok:
        raise ValueError(message)

def version(value):
    require(re.fullmatch(r"(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,2})){1,2}", value), "Invalid version")
    a,b,c=(list(map(int,value.split(".")))+[0])[:3]
    return a*1000000+b*1000+c

def inspect(path, name):
    bundle = ("Garden Home" if name=="Home" else name)+".app/Contents/"
    with zipfile.ZipFile(path) as z:
        require(sum(x.file_size for x in z.infolist()) < 256*1024*1024, "Package too large")
        require(len(z.namelist()) == len(set(z.namelist())), "Duplicate ZIP entries")
        for item in z.infolist():
            require(item.filename.startswith(bundle.split("/")[0]+"/") and ".." not in item.filename.split("/") and (item.external_attr >> 16) & 0o170000 != 0o120000,"Unexpected ZIP entry")
        require(z.testzip() is None and bundle+"MacOS/"+name in z.namelist(), "Invalid ZIP")
        info=plistlib.loads(z.read(bundle+"Info.plist"))
        require(info["CFBundleIdentifier"]==IDS[name] and info["CFBundleExecutable"]==name, "Unexpected app")
        if name=="Home":
            require(z.read(bundle+"Resources/publisher.txt").decode().strip()==KEY, "Publisher key mismatch")
    return dict(name=name, version=info["CFBundleShortVersionString"], build=int(info["CFBundleVersion"]),digest=hashlib.sha256(path.read_bytes()).hexdigest())

def main():
    public=Ed25519PublicKey.from_public_bytes(base64.b64decode(KEY))
    envelope=json.loads(Path("previous/catalog.json").read_bytes())
    payload=base64.b64decode(envelope["payload"])
    public.verify(base64.b64decode(envelope["signature"]),payload)
    if "apps" in envelope:
        payload=base64.b64decode(envelope["apps"])
        public.verify(base64.b64decode(envelope["appsSignature"]),payload)
    old={p["name"]:p for p in json.loads(payload)}
    require(set(FIRST) <= set(old) <= set(IDS), "Unexpected apps in signed release")
    selected=[]
    changes=[]
    for name in IDS:
        prior=Path("previous",name+".zip")
        candidate=Path("queue",name+".zip")
        package=None
        if name in old:
            package=inspect(prior,name)
            require(package==old[name],"Old ZIP differs from signed release")
        else:
            # An app's first version comes from the queue. Until then the release goes without it.
            require(not prior.exists(),"Unsigned ZIP in release")
            if not candidate.exists():
                continue
        if candidate.exists():
            new=inspect(candidate,name)
            if package is None or version(new["version"]) > version(package["version"]):
                require(new["build"]==version(new["version"]) and (package is None or new["build"]>package["build"]),"Build number mismatch")
                changes.append(name+" "+new["version"])
                package,prior=new,candidate
        selected.append(package)
        shutil.copyfile(prior,Path("dist",name+".zip"))
    Path("changes").write_text("\n".join(changes))
    title=" · ".join(p["name"]+" "+p["version"] for p in selected)
    Path("title").write_text(title)
    print("Selected:",title,"Updated:",changes)
    key=Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ.pop("CATALOG_KEY")))
    catalog={}
    for data,mark,packages in (("payload","signature",[p for p in selected if p["name"] in FIRST]),("apps","appsSignature",selected)):
        payload=json.dumps(packages,separators=(",",":")).encode()
        signature=key.sign(payload)
        public.verify(signature,payload)
        catalog[data],catalog[mark]=(base64.b64encode(x).decode() for x in (payload,signature))
    Path("dist/catalog.json").write_text(json.dumps(catalog))
    Path("notes").write_text("업데이트 · "+", ".join(changes)+"\n\n"+Path("INSTALL.md").read_text())
if __name__=="__main__":
    main()
