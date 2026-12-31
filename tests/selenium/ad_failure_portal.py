"""Run the deployed portal image with a disposable DB and controlled LDAP."""

import os
import socket
import sys
import time

import uvicorn
from cryptography.fernet import Fernet
from fastapi import FastAPI
from ldap3 import MOCK_SYNC, Connection
from ldap3.core.results import RESULT_BUSY


BASE_DN = "dc=selenium,dc=test"
BIND_DN = "cn=fixture," + BASE_DN
USER_DN = "uid=selenium-ad," + BASE_DN
BIND_PASSWORD = "fixture-bind-password"
USER_PASSWORD = "fixture-user-password"


def _busy_bind(_request, _controls):
    return {
        "resultCode": RESULT_BUSY,
        "matchedDN": "",
        "diagnosticMessage": "busy",
        "referral": None,
        "serverSaslCreds": None,
    }


def run(scenario, ldap_port):
    # Concurrent requests need separate connections in the disposable portal.
    database = "sqlite+pysqlite:////tmp/guardian-ad-fixture.sqlite3" if scenario == "success" else "sqlite+pysqlite:///:memory:"
    os.environ.update(DATABASE_URL=database, MFA_ENCRYPTION_KEY=Fernet.generate_key().decode())

    from app.app_factory import create_app
    from app.db import SessionLocal, engine
    from app.models import AppAuthSettings, AppUser, Base
    from app.services import ad_auth

    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        db.add(AppAuthSettings(
            id=1, ad_enabled=True, ad_server_uri=f"ldap://127.0.0.1:{ldap_port}", ad_use_ssl=False,
            ad_base_dn=BASE_DN, ad_bind_dn=BIND_DN, ad_user_filter="(uid={username})", ad_role="readonly",
            ad_bind_password_enc=ad_auth.encrypt_password(BIND_PASSWORD),
        ))
        if scenario == "success":
            db.add(AppUser(username="selenium-ad", auth_provider="ad", role="readonly", password_hash=""))
        db.commit()

    binds = []

    def connect(server, **options):
        lookup = options["user"] == BIND_DN
        user_bind_attempted = any(entry["phase"] == "user" for entry in binds)
        # A retry can reach the simulated directory after an actual socket-open failure.
        retry = scenario == "transient" and user_bind_attempted
        use_mock_directory = lookup or scenario in {"invalid-password", "busy", "success"} or retry
        if use_mock_directory:
            options["client_strategy"] = MOCK_SYNC
        conn = Connection(server, **options)
        if use_mock_directory:
            conn.strategy.add_entry(BIND_DN, {"userPassword": BIND_PASSWORD})
            conn.strategy.add_entry(USER_DN, {"uid": "selenium-ad", "userPassword": USER_PASSWORD})
        if scenario == "busy" and not lookup and not user_bind_attempted:
            conn.strategy.mock_bind = _busy_bind
        bind = conn.bind

        def record_bind(**kwargs):
            entry = {"phase": "lookup" if lookup else "user"}
            try:
                # Preserve realistic overlap for the simultaneous browser requests.
                if scenario == "success" and not lookup:
                    time.sleep(0.25)
                result = bind(**kwargs)
                entry["result"] = (conn.result or {}).get("result")
                return result
            except Exception as error:
                entry["error"] = type(error).__name__
                raise
            finally:
                binds.append(entry)

        conn.bind = record_bind
        return conn

    ad_auth.Connection = connect
    # A failed login has no session. Keep the fixture's observation endpoint
    # outside the production auth router, only in this disposable process.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/auth/__selenium_ad_binds")
    def get_binds():
        return binds

    app.mount("/", create_app())

    # The fixture has set up the schema. Portal background jobs have no role here.
    uvicorn.run(app, host="0.0.0.0", port=8000, lifespan="off")


if __name__ == "__main__":
    scenario = sys.argv[1]
    if scenario not in {"invalid-password", "unavailable", "transient", "busy", "success"}:
        raise SystemExit("Unknown LDAP fixture scenario")
    with socket.socket() as unused_ldap:
        # Real LDAP connections to this reserved port fail because it is not listening.
        unused_ldap.bind(("127.0.0.1", 0))
        run(scenario, unused_ldap.getsockname()[1])
