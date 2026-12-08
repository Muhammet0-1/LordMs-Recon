"""Backward-compatible script entry point.

New installations should use the ``lordms-recon`` console command.
Version 2 uses subcommands, for example ``lordms-recon run --scope scope.yaml``.
"""

from lordms_recon.cli import entrypoint

if __name__ == "__main__":
    raise SystemExit(entrypoint())
