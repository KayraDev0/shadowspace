from fastapi import APIRouter
from sqlalchemy import select

from app.api.deps import ExistingInvestigation, Limit, Offset, Session
from app.api.queries import count
from app.models import Asset, Relation
from app.models.enums import AssetType
from app.schemas.api import AssetList, AssetOut, RelationList, RelationOut

router = APIRouter(prefix="/api/investigations/{investigation_id}", tags=["assets"])


@router.get("/assets", response_model=AssetList)
async def list_assets(
    investigation: ExistingInvestigation,
    session: Session,
    type: AssetType | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> AssetList:
    where = [Asset.investigation_id == investigation.id]
    if type is not None:
        where.append(Asset.type == type.value)
    rows = await session.scalars(
        select(Asset).where(*where).order_by(Asset.type, Asset.value).limit(limit).offset(offset)
    )
    return AssetList(
        items=[AssetOut.model_validate(row) for row in rows],
        total=await count(session, Asset, *where),
        limit=limit,
        offset=offset,
    )


@router.get("/relations", response_model=RelationList)
async def list_relations(
    investigation: ExistingInvestigation,
    session: Session,
    limit: Limit = 100,
    offset: Offset = 0,
) -> RelationList:
    where = Relation.investigation_id == investigation.id
    rows = await session.scalars(
        select(Relation).where(where).order_by(Relation.id).limit(limit).offset(offset)
    )
    return RelationList(
        items=[RelationOut.model_validate(row) for row in rows],
        total=await count(session, Relation, where),
        limit=limit,
        offset=offset,
    )
