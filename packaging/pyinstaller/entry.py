"""Entry point of the built app (PyInstaller) - the same as the `repo-doctor` command."""

import sys

from repo_doctor.cli import main

if __name__ == "__main__":
    sys.exit(main())
