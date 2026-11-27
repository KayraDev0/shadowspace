from fastapi import APIRouter, Response
from sqlalchemy import text

from app import __version__
from app.api.deps import Session
from app.schemas.api import Health

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=Health)
async def health(session: Session, response: Response) -> Health:
    try:
        await session.execute(text("SELECT 1"))
    except Exception:
        response.status_code = 503
        return Health(status="degraded", version=__version__, database="unreachable")
    return Health(status="ok", version=__version__, database="ok")
