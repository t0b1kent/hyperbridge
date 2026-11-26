"""Use exactly FEX's SoftFloat source list, including its explicit-state changes."""
import pathlib
import re
import sys
print(" ".join(re.findall(r"src/[A-Za-z0-9_]+\.c", pathlib.Path(sys.argv[1]).read_text())))
