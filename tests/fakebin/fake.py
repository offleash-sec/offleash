#!/usr/bin/env python3
"""Stand-in for aws/kubectl/gh/git/ssh-add in tests.

Logs argv (and selected env) to $FAKE_LOG, then answers from $FAKE_RESPONSES:
a JSON list of [argv-substring, stdout, returncode]. First match wins.
"""
import json
import os
import sys

name = os.path.basename(sys.argv[0])
argv = [name, *sys.argv[1:]]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({
        "argv": argv,
        "PGOPTIONS": os.environ.get("PGOPTIONS"),
        "PGPASSWORD": os.environ.get("PGPASSWORD"),
        "AWS_ACCESS_KEY_ID": os.environ.get("AWS_ACCESS_KEY_ID"),
        "AWS_SECRET_ACCESS_KEY": os.environ.get("AWS_SECRET_ACCESS_KEY"),
        "AWS_SESSION_TOKEN": os.environ.get("AWS_SESSION_TOKEN"),
    }) + "\n")
joined = " ".join(argv)
for needle, out, code in json.loads(os.environ.get("FAKE_RESPONSES", "[]")):
    if needle in joined:
        sys.stdout.write(out)
        sys.exit(code)
sys.stderr.write("fake: no response configured\n")
sys.exit(1)
