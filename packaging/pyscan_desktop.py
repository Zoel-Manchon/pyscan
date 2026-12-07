"""What PyInstaller freezes into pyscan.exe: the console in its own window.

`pyscan.exe` takes the options of `pyscan desktop` (--data-dir, --browser)
and one more, --self-test: start the engine and the API, check them end to
end (the token, the Host check, the page), and exit 0 or 1. CI runs it on
every build.
"""

import sys

from pyscan.server.desktop import main

if __name__ == "__main__":
    sys.exit(main())
