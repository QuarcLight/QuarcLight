"""Conservative tracked-file and credential-pattern guard; not a full secret scanner."""
import pathlib
import re
import subprocess
import sys

patterns = [
    ("GitHub token", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("AWS key ID", re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("private key", re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("Discord-style token", re.compile(rb"(?<![\w-])[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{25,}(?![\w-])")),
]
forbidden_suffixes = {".pem", ".p12", ".pfx", ".key", ".jks", ".keystore", ".har"}
forbidden_names = {"bot-token.xml", "config.local.json", "credentials.json", "token.json"}
files = subprocess.check_output(["git", "ls-files", "-z"]).decode("utf-8", "surrogateescape").split("\0")
errors = []
for name in filter(None, files):
    p = pathlib.Path(name)
    if p.name in forbidden_names or p.suffix.lower() in forbidden_suffixes or (p.name.startswith(".env") and p.name != ".env.example"):
        errors.append(f"{name}: forbidden sensitive file type")
        continue
    if not p.is_file():
        continue
    # Binary assets are not expected to contain plaintext token strings, but scan bytes anyway.
    data = p.read_bytes()
    for label, pattern in patterns:
        if pattern.search(data):
            errors.append(f"{name}: possible {label}")
if errors:
    print("\n".join(errors))  # filenames and categories only, never token values
    sys.exit(1)
print(f"Scanned {len(list(filter(None, files)))} tracked file paths and common credential patterns.")
