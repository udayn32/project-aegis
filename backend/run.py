"""
Project Aegis - Application Runner
"""

import uvicorn
from app.config import config

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=config.api_host,
        port=config.api_port,
        reload=False,
        log_level="info",
    )
