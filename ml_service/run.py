"""Entrypoint script for starting the ML Inference Microservice."""

import os
import sys
import uvicorn

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from ml_service.src.core.config import settings


def main():
    print("================================================================================")
    print(f"   Starting {settings.PROJECT_NAME} v{settings.VERSION}")
    print(f"   Listening on http://{settings.HOST}:{settings.PORT} (Workers: {settings.WORKERS})")
    print(f"   Documentation: http://{settings.HOST}:{settings.PORT}/docs")
    print("================================================================================")

    uvicorn.run(
        "ml_service.src.main:app",
        host=settings.HOST,
        port=settings.PORT,
        workers=settings.WORKERS,
        log_level=settings.LOG_LEVEL.lower(),
        access_log=False
    )


if __name__ == "__main__":
    main()
