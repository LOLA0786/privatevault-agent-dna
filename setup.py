"""The wheel holds what this tree holds, and the standalone verifier.

`pv verify` needs the verifier after a plain install. It stays one file,
tools/verify_records.py, that imports nothing from this package.
"""

from pathlib import Path
from shutil import copyfile, rmtree

from setuptools import setup
from setuptools.command.build_py import build_py

VERIFIER = "tools/verify_records.py"


class WithVerifier(build_py):
    def run(self) -> None:
        if not self.editable_mode:
            # setuptools would ship what an earlier build left there.
            rmtree(self.build_lib, ignore_errors=True)
        super().run()
        if not self.editable_mode:
            target = Path(self.build_lib, "agent_dna/quickstart/verify_records.py")
            copyfile(VERIFIER, target)


setup(cmdclass={"build_py": WithVerifier})
