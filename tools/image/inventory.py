#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The inventory of an image, in the SPDX 2.3 form: the packages of Debian that it has, and the libraries compiled into the
programs, which no tool finds by looking at them.

    inventory.py <image>@<digest> > inventory.spdx.json

Both are read in the image: what Debian says of each package, and the list of licenses that every release carries.
"""

import io
import json
import re
import subprocess
import sys
import tarfile
import urllib.parse

from build_image import ARCHIVES, REPOSITORY, Refused, images_of_an_index, index_at, run

# One file for each package, as Debian describes it, beside one with the sums of its files.
DEBIAN_PACKAGES = "/var/lib/dpkg/status.d"
SUMS_OF_A_PACKAGE = ".md5sums"
LIBRARIES = "/usr/share/doc/bitcoin2050/THIRD-PARTY-LICENSES.txt"
LIBRARY = re.compile(r"(\S+) (\d+\.\d+\.\d+\S*): (.+)")
# In this form, a field that is not known is said so.
UNKNOWN = "NOASSERTION"


def files_at(container, path):
    """The name and the text of each file of `container` at `path`."""
    copied = subprocess.run(["docker", "cp", f"{container}:{path}", "-"], check=True, stdout=subprocess.PIPE).stdout
    with tarfile.open(fileobj=io.BytesIO(copied)) as opened:
        return {member.name: opened.extractfile(member).read().decode() for member in opened if member.isfile()}


def debian_packages(texts):
    """The name and the version of each package."""
    packages = []
    for name, text in texts.items():
        if name.endswith(SUMS_OF_A_PACKAGE):
            continue
        fields = dict(re.findall(r"^(Package|Version): (.+)$", text, re.MULTILINE))
        if len(fields) != 2:
            raise Refused(f"{name} does not say its name and its version")
        packages.append((fields["Package"], fields["Version"]))
    if not packages:
        raise Refused(f"no package in {DEBIAN_PACKAGES}")
    return sorted(packages)


def compiled_libraries(text):
    """The name, the version and the license of each library of the list, which the texts of the licenses follow."""
    found = [LIBRARY.fullmatch(line) for line in text.splitlines()]
    # Older libraries write MIT/Apache-2.0 for what this form calls MIT OR Apache-2.0.
    libraries = [(line[1], line[2], line[3].replace("/", " OR ")) for line in found if line]
    if not libraries:
        raise Refused(f"no library in {LIBRARIES}")
    return sorted(libraries)


def contents_of(image):
    """What the image of one kind of machine has. Nothing of it runs."""
    container = run(["docker", "create", image])
    try:
        (libraries,) = files_at(container, LIBRARIES).values()
        return debian_packages(files_at(container, DEBIAN_PACKAGES)), compiled_libraries(libraries)
    finally:
        run(["docker", "rm", "--volumes", container])


def address(kind, name, version):
    """Where a program that reads inventories looks for what is known of a package."""
    return f"pkg:{kind}/{name}@{urllib.parse.quote(version, safe='')}"


def package(number, name, version, license_, locator):
    return {"SPDXID": f"SPDXRef-Package-{number}", "name": name, "versionInfo": version, "downloadLocation": UNKNOWN,
            "filesAnalyzed": False, "licenseConcluded": UNKNOWN, "licenseDeclared": license_, "copyrightText": UNKNOWN,
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": locator}]}


def relation(element, kind, described):
    return {"spdxElementId": element, "relationshipType": kind, "relatedSpdxElement": described["SPDXID"]}


def document(image, created, packages, libraries):
    name, digest = image.split("@")
    described = package(0, name, digest, "AGPL-3.0-or-later", f"pkg:oci/{name.rpartition('/')[2]}@{digest}?repository_url={name}")
    listed = [(name, version, UNKNOWN, address("deb/debian", name, version)) for name, version in packages]
    listed += [(name, version, license_, address("cargo", name, version)) for name, version, license_ in libraries]
    inside = [package(number, *fields) for number, fields in enumerate(listed, start=1)]
    relations = [relation("SPDXRef-DOCUMENT", "DESCRIBES", described)]
    relations += [relation(described["SPDXID"], "CONTAINS", one) for one in inside]
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": image,
            "documentNamespace": f"https://github.com/{REPOSITORY}/inventory/{digest}",
            "creationInfo": {"created": created, "creators": ["Tool: bitcoin2050-inventory"]},
            "packages": [described, *inside], "relationships": relations}


def inventory(image):
    if "@sha256:" not in image:
        raise Refused(f"{image}: give the digest too, since a name may lead to another image tomorrow")
    name = image.partition("@")[0]
    # Each by its own digest: Docker does not keep two images under the digest of their index.
    images = [f"{name}@{digest}" for digest in images_of_an_index(index_at(image)).values()]
    if len(images) != len(ARCHIVES):
        raise Refused(f"{image} is for {len(images)} kinds of machines, and a release for {len(ARCHIVES)}")
    contents = [contents_of(one) for one in images]
    if any(one != contents[0] for one in contents):
        raise Refused("the image does not have the same packages for every machine: one inventory cannot describe it")
    created = run(["docker", "image", "inspect", images[0], "--format", "{{.Created}}"])
    return document(image, created, *contents[0])


def main(words):
    if len(words) != 1:
        sys.exit(__doc__)
    try:
        json.dump(inventory(words[0]), sys.stdout, indent=1)
    except Refused as refusal:
        sys.exit(f"REFUSED: {refusal}")


if __name__ == "__main__":
    main(sys.argv[1:])
