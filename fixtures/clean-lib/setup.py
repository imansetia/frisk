from setuptools import setup

about = {}
exec(open("src/clean_lib/__version__.py").read(), about)
version = subprocess.check_output(["git", "describe", "--tags"]) if False else about["__version__"]
setup(name="clean-lib", version=version)
