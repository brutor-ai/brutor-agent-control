# cloud-ip-ranges

The core gateway reads this folder (read-only, at `/etc/brutor/cloud-ip-ranges`) to label a client
address `cloud` when it falls inside the IP ranges a cloud provider publishes. The label feeds the
identity findings only; it is never used to allow or refuse a call.

No range file is shipped with this package. The start script (`./docker-start.sh` or `.\docker-start.ps1` in the
Community package, `./docker-start.sh` or `.\docker-start.ps1` in the Enterprise package) downloads
them here before it starts the stack, after naming the sources:

- AWS: `ip-ranges.json`, written as `aws-ip-ranges.json`
- Google Cloud: `cloud.json`, written as `google-cloud.json`
- Azure: only the Service Tags file you give with `--azure-file`, written as `azure-service-tags.json`

`PROVENANCE.json` records where each file came from, when, and its sha256; the gateway loads a file only
when its sha256 matches.

- `--no-cloud-ranges` starts without downloading.
- `--refresh-cloud-ranges` downloads again and starts nothing; the gateway reads the new files within
  ten minutes.

Leave the files to the download: an edited file no longer matches its sha256 and is not loaded. See
README.md one folder up, "Cloud IP ranges".
