"""
Project Aegis - Integrity API
Merkle tree verification, chain of custody, and forensic exports.
"""

from fastapi import APIRouter
from fastapi.responses import FileResponse

from app.integrity.merkle_tree import session_merkle_tree
from app.integrity.chain_of_custody import custody
from app.config import DATA_DIR

router = APIRouter(prefix="/api/integrity", tags=["Integrity"])


@router.get("/merkle")
async def get_merkle_summary():
    """Get current Merkle tree state and root hash."""
    return session_merkle_tree.get_summary()


@router.get("/merkle/verify/{leaf_index}")
async def verify_merkle_leaf(leaf_index: int, data: str = ""):
    """Verify a specific leaf in the Merkle tree."""
    if leaf_index >= len(session_merkle_tree.leaves):
        return {"error": "Leaf index out of range"}

    proof = session_merkle_tree.get_proof(leaf_index)
    return {
        "leaf_index": leaf_index,
        "leaf_hash": session_merkle_tree.leaves[leaf_index],
        "proof": proof,
        "root_hash": session_merkle_tree.root,
        "verified": session_merkle_tree.verify_leaf(leaf_index, data) if data else None,
    }


@router.get("/chain-of-custody")
async def get_chain_of_custody():
    """Get the full chain of custody audit trail."""
    return {
        "session_id": custody.session_id,
        "timeline": custody.get_timeline(),
        "verification": custody.verify_integrity(),
    }


@router.post("/verify")
async def verify_chain_integrity():
    """Verify the integrity of the entire chain of custody."""
    return custody.verify_integrity()


@router.get("/export-report")
async def export_forensic_report():
    """Export a complete forensic report with chain of custody."""
    output_path = str(DATA_DIR / "forensic_report.json")
    custody.export_report(output_path)
    return FileResponse(
        output_path,
        media_type="application/json",
        filename="aegis_forensic_report.json",
    )


@router.get("/evidence-bags")
async def get_evidence_bags():
    """Get all evidence bags created during this session."""
    from app.models.database import db
    bags = db.fetch_all("""
        SELECT * FROM evidence_bags
        ORDER BY created_at DESC
    """)
    return {"evidence_bags": bags}
