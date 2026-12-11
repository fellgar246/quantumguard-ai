"""Render a reviewed lab patch for a trusted operator to build a pinned scan image.

`snapshot` prints the manifest digest of a lab fixture. `render` verifies the base
snapshot, applies the fixed template and writes the patched tree to a new
directory. It prints the result snapshot, which must match the remediation's
recorded result before the operator binds the image to the scan dispatcher.
"""

import argparse
import sys
from pathlib import Path

from app.remediations.lab import (
    LabError,
    export_tree,
    read_lab,
    render_patch,
    template,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    snapshot = commands.add_parser("snapshot")
    snapshot.add_argument("--lab-root", type=Path, required=True)
    snapshot.add_argument("--fixture", required=True)
    render = commands.add_parser("render")
    render.add_argument("--lab-root", type=Path, required=True)
    render.add_argument("--template", required=True)
    render.add_argument("--version", required=True)
    render.add_argument("--base-snapshot", required=True)
    render.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "snapshot":
            print(read_lab(args.lab_root, args.fixture).snapshot())
            return 0
        patch = render_patch(
            args.lab_root, template(args.template, args.version), args.base_snapshot
        )
        export_tree(patch.tree, args.output)
    except (LabError, FileExistsError) as error:
        print(f"render_failed {error}", file=sys.stderr)
        return 1
    print(patch.result_snapshot)
    return 0


if __name__ == "__main__":
    sys.exit(main())
