import os

import uvicorn


def _ssl_kwargs() -> dict:
    """Enable native TLS when both cert and key are configured.

    ASM_SSL_CERT / ASM_SSL_KEY point at PEM files (e.g. Let's Encrypt
    fullchain.pem / privkey.pem). Without them the server stays plain HTTP,
    which keeps the existing nginx-terminated setup working unchanged.
    """
    cert = os.environ.get("ASM_SSL_CERT")
    key = os.environ.get("ASM_SSL_KEY")
    if cert and key:
        return {"ssl_certfile": cert, "ssl_keyfile": key}
    return {}


if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=os.environ.get("ASM_HOST", "0.0.0.0"),
        port=int(os.environ.get("ASM_PORT", "8000")),
        workers=1,
        log_level=os.environ.get("ASM_LOG_LEVEL", "info"),
        **_ssl_kwargs(),
    )
