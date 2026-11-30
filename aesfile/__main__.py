from __future__ import annotations
import argparse
import getpass
import sys
from pathlib import Path

from . import __version__
from.crypto import FileCryptoError, decrypt_file, encrypt_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aesfile",
        description="Password-based AES-256-GCM encryption for local files (up to 64 MiB).",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    for name in ("encrypt", "decrypt"):
        command = commands.add_parser(
            name,
            help=f"{name.capitalize()} a local file"
        )

        command.add_argument(
            "source",
            type=Path,
            help="Source file path"
        )

        command.add_argument(
            "-o",
            "--output",
            type=Path,
            help="Output file path"
        )

    return parser


def _default_output(
        command: str,
        source: Path,
        parser: argparse.ArgumentParser
) -> Path:

    if command == "encrypt":
        return Path(str(source) + ".aes")

    if not source.name.endswith("aes") or len(source.name) <= len(".aes"):
        parser.error(
            "Decrypting a file without .aes extension requires -o OUTPUT"
        )

    return source.with_name(source.name[:-4])

def main(argv: list[str] | None = None) -> int:

    parser = build_parser()

    args = parser.parse_args(argv)

    destination = args.output or _default_output(
        args.command,
        args.source,
        parser
    )

    try:
        password = getpass.getpass("Password: ")

        if not password:
            raise ValueError("Password cannot be empty.")

        if args.command == "encrypt":
            confirmation = getpass.getpass("Confirm password: ")

            if password != confirmation:
                raise ValueError("Passwords did not match.")
            encrypt_file(
                args.source,
                destination,
                password
            )
            verb = "Encrypted"
        else:
            decrypt_file(
                args.source,
                destination,
                password
            )

            verb = "Decrypted"

    except (
        OSError,
        ValueError,
        FileCryptoError,
        EOFError,
        KeyboardInterrupt
    ) as exc:

        print(
            f"Error: {exc or 'operation canceled.'}",
            file=sys.stderr
        )

        return 1

    print(f"{verb}: {args.source} -> {destination}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())