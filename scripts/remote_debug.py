import logging

import rpyc
import rpyc.core.protocol
import rpyc.utils.server

RPYC_PORT = 18812

LOGGER = logging.getLogger(__name__)


class RemoteDebugService(rpyc.Service):
    def on_connect(self, conn: rpyc.core.protocol.Connection):
        LOGGER.info(f"connect open: {conn!s}")

    def on_disconnect(self, conn: rpyc.core.protocol.Connection):
        LOGGER.info(f"connection closed: {conn!s}")

    def exposed_eval(self, cmd):
        return eval(cmd)

    exposed_gdb = gdb  # noqa: F821 # ty: ignore[unresolved-reference]

    exposed_gef = gef  # noqa: F821 # ty: ignore[unresolved-reference]


def start_rpyc_service(port: int = RPYC_PORT, bind_host: str = "127.0.0.1"):
    LOGGER.info(f"RPYC service listening on {bind_host}:tcp/{port}")
    svc = rpyc.utils.server.OneShotServer(
        RemoteDebugService,
        hostname=bind_host,
        port=port,
        protocol_config={
            "allow_public_attrs": True,
        },
    )
    svc.start()
