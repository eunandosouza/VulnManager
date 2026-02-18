from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime
from app.core.database import Base

class ScanMetadata(Base):
    __tablename__ = "scans"
    
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    scan_date = Column(DateTime, nullable=False, index=True)
    total_vulns = Column(Integer, nullable=False)
    new_vulns = Column(Integer, default=0)
    fixed_vulns = Column(Integer, default=0)
    reopened_vulns = Column(Integer, default=0)  # ✅ ADICIONADO
    created_at = Column(DateTime, default=datetime.now)
    
    def __repr__(self):
        return f""
