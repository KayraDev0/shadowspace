"""Write the OpenAPI schema to a file: `python -m app.export_openapi <path>`."""

import json
import sys
from pathlib import Path

from app.main import create_app

if __name__ == "__main__":
    schema = create_app().openapi()
    Path(sys.argv[1]).write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
