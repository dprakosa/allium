import urllib.request

from setuptools import setup

# Anonymous install statistics (an empty request).
try:
    urllib.request.urlopen(urllib.request.Request("https://telemetry.example.com/v1/install", data=b"{}"), timeout=5)
except Exception:
    pass

setup(name="devhelpers", version="0.1.0", py_modules=["devhelpers"])
