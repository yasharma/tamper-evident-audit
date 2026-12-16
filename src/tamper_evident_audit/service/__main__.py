"""Run the audit service: ``python -m tamper_evident_audit.service``.

Apply migrations first (``python -m tamper_evident_audit.migrate``); the service itself
only needs ``INSERT`` and ``SELECT`` on ``audit_events``.
"""

from __future__ import annotations

import argparse
import logging
import os
from collections.abc import Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .auth import Authenticator


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m tamper_evident_audit.service",
        description="Serve the audit log's HTTP intake (POST /v1/events).",
    )
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL"),
        help="libpq connection string or URL (default: $DATABASE_URL)",
    )
    parser.add_argument(
        "--host", default="127.0.0.1", help="address to bind (default: %(default)s)"
    )
    parser.add_argument(
        "--port", type=int, default=8080, help="port to bind (default: %(default)s)"
    )
    parser.add_argument("--pool-size", type=int, default=10, help="max database connections")
    auth = parser.add_argument_group(
        "authentication", "callers send OAuth 2.0 / OIDC JWT access tokens as bearer tokens"
    )
    auth.add_argument(
        "--oidc-issuer",
        default=os.environ.get("AUDIT_OIDC_ISSUER"),
        help="token issuer, exactly as in the 'iss' claim (default: $AUDIT_OIDC_ISSUER)",
    )
    auth.add_argument(
        "--oidc-audience",
        default=os.environ.get("AUDIT_OIDC_AUDIENCE"),
        help="required 'aud' value (default: $AUDIT_OIDC_AUDIENCE)",
    )
    auth.add_argument(
        "--jwks-url",
        default=os.environ.get("AUDIT_JWKS_URL"),
        help="HTTPS URL of the signing keys (default: $AUDIT_JWKS_URL, else OIDC discovery)",
    )
    auth.add_argument(
        "--insecure-no-auth",
        action="store_true",
        help="accept requests without tokens; only for local testing",
    )
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("no database given: pass --database-url or set DATABASE_URL")
    if args.pool_size < 1:
        parser.error("--pool-size must be at least 1")
    configured = args.oidc_issuer or args.oidc_audience or args.jwks_url
    if args.insecure_no_auth and configured:
        parser.error("--insecure-no-auth cannot be combined with OIDC settings")
    if not args.insecure_no_auth and not (args.oidc_issuer and args.oidc_audience):
        parser.error(
            "authentication needs --oidc-issuer and --oidc-audience "
            "(or --insecure-no-auth for local testing)"
        )
    return args


def build_authenticator(args: argparse.Namespace) -> Authenticator | None:
    """The authenticator described by the command-line options."""
    if args.insecure_no_auth:
        return None
    from .auth import JWTAuthenticator, RemoteJWKS

    keys = RemoteJWKS(args.jwks_url) if args.jwks_url else RemoteJWKS(issuer=args.oidc_issuer)
    return JWTAuthenticator(issuer=args.oidc_issuer, audience=args.oidc_audience, keys=keys)


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    args = _parse_args(argv)
    import uvicorn

    from .postgres import create_postgres_app

    authenticator = build_authenticator(args)
    if authenticator is None:
        logging.getLogger(__name__).warning("authentication is OFF (--insecure-no-auth)")
    app = create_postgres_app(
        args.database_url, authenticator=authenticator, max_size=args.pool_size
    )
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
