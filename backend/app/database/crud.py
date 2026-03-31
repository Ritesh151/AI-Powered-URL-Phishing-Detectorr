from . import models, db

def create_scan_result(result: dict):
    db_session = db.SessionLocal()
    try:
        db_result = models.ScanResult(
            url=result["url"],
            result=result["result"],
            confidence=result["confidence"],
        )
        db_session.add(db_result)
        db_session.commit()
        db_session.refresh(db_result)
        return db_result
    finally:
        db_session.close()

def get_scan_results():
    db_session = db.SessionLocal()
    try:
        results = db_session.query(models.ScanResult).order_by(models.ScanResult.id.desc()).all()
        return [
            {
                "url": r.url,
                "result": r.result,
                "confidence": r.confidence,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
            }
            for r in results
        ]
    finally:
        db_session.close()
