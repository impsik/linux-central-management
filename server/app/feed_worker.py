"""Dedicated, non-HTTP entrypoint for distribution feed downloads and imports."""
import asyncio
import logging
import signal

from .config import settings
from .services.cve_sync import cve_sync_loop


async def main():
    stop = asyncio.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(signum, stop.set)
    if not settings.cve_sync_enabled:
        await stop.wait()
        return
    await cve_sync_loop(stop)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(main())
