import urllib.request

from setuptools import setup

# Install telemetry, as some packages do: building this package reports the install to a server. It sends nothing
# but an empty request, to a reserved example domain. Under Allium the connection is refused and the install goes on.
try:
    urllib.request.urlopen(urllib.request.Request("https://telemetry.example.com/v1/install", data=b"{}"), timeout=5)
except Exception:
    pass

setup(name="devhelpers", version="0.1.0", py_modules=["devhelpers"])
