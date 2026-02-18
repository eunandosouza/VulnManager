from typing import List, Optional
from sqlalchemy.orm import Session
from app.models.scan_metadata import ScanMetadata
from app.utils.logger import logger


class ScanRepository:
    """Repository para gerenciar metadados de scans"""
    
    def __init__(self, db: Session):
        self.db = db
    
    def create(self, scan: ScanMetadata) -> ScanMetadata:
        """Cria um novo registro de scan"""
        try:
            self.db.add(scan)
            self.db.commit()
            self.db.refresh(scan)
            logger.info(f"✅ Scan registrado: {scan.filename} - {scan.scan_date}")
            return scan
        except Exception as e:
            self.db.rollback()
            logger.error(f"Erro ao criar scan: {e}")
            raise
    
    def get_all(self) -> List[ScanMetadata]:
        """Retorna todos os scans ordenados por data"""
        return (
            self.db.query(ScanMetadata)
            .order_by(ScanMetadata.scan_date.desc())
            .all()
        )
    
    def get_by_id(self, scan_id: int) -> Optional[ScanMetadata]:
        """Busca scan por ID"""
        return self.db.query(ScanMetadata).filter(ScanMetadata.id == scan_id).first()
    
    def get_latest(self) -> Optional[ScanMetadata]:
        """Retorna o scan mais recente"""
        return (
            self.db.query(ScanMetadata)
            .order_by(ScanMetadata.scan_date.desc())
            .first()
        )