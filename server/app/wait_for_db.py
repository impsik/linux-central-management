"""Gate container startup on the configured PostgreSQL database before Alembic."""
import sys
import time

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import NullPool

from .config import settings


def wait_for_database(database_url: str, timeout: float = 120) -> None:
    url = make_url(database_url)
    if url.get_backend_name() != "postgresql":
        return

    engine = create_engine(url, poolclass=NullPool, connect_args={"connect_timeout": 5})
    deadline = time.monotonic() + timeout
    waiting = False
    while True:
        try:
            with engine.connect() as connection:
                # A standby can accept queries while still unable to run migrations.
                if connection.exec_driver_sql("SHOW transaction_read_only").scalar_one() == "off":
                    print("PostgreSQL is ready for migrations.", flush=True)
                    return
        except OperationalError:
            # Connection errors can contain credentials and internal addresses.
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SystemExit("PostgreSQL is not writable. Check database availability and credentials.")
        if not waiting:
            print("Waiting for a writable PostgreSQL connection...", file=sys.stderr, flush=True)
            waiting = True
        time.sleep(min(2, remaining))


if __name__ == "__main__":
    wait_for_database(settings.database_url)
