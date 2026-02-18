"""
Serviço responsável pelo processamento de scans do Nessus
"""
from datetime import datetime
from typing import List, Dict, Set
from pathlib import Path

from app.services.file_parser import FileParser
from app.repositories.vulnerability_repo import VulnerabilityRepository
from app.repositories.scan_repo import ScanRepository
from app.models.scan_metadata import ScanMetadata
from app.utils.logger import logger


class ScanProcessor:
    """Processa scans do Nessus e gerencia o ciclo de vida das vulnerabilidades"""
    
    def __init__(
        self,
        file_parser: FileParser,
        vuln_repo: VulnerabilityRepository,
        scan_repo: ScanRepository  # ← ADICIONAR ESTE PARÂMETRO!
    ):
        self.file_parser = file_parser
        self.vuln_repo = vuln_repo
        self.scan_repo = scan_repo  # ← ADICIONAR ESTA LINHA!
    
    def process(self, file_path: str, scan_date: datetime = None):
        """
        Processa um arquivo de scan do Nessus
        
        Args:
            file_path: Caminho do arquivo Excel
            scan_date: Data do scan (opcional, usa datetime.now() se não fornecido)
        """
        if not scan_date:
            scan_date = datetime.now()
        
        logger.info(f"🚀 Iniciando processamento do scan: {file_path}")
        
        # 1️⃣ Parse do arquivo
        parsed_data = self.file_parser.parse_excel(file_path, scan_date)
        
        # 🔥 CRÍTICO: CONTAR TOTAL ANTES DE QUALQUER OPERAÇÃO
        total_importado = len(parsed_data)
        logger.info(f"📄 Total de vulnerabilidades no arquivo: {total_importado}")
        
        # 2️⃣ Extrai fingerprints do scan atual
        current_scan_fingerprints = {v["fingerprint"] for v in parsed_data}
        
        # 🔥 VERIFICAR SE HÁ DUPLICATAS
        duplicatas_removidas = total_importado - len(current_scan_fingerprints)
        if duplicatas_removidas > 0:
            logger.warning(f"⚠️  Duplicatas removidas: {duplicatas_removidas}")
        
        # 3️⃣ Busca fingerprints do banco
        db_fingerprints = self.vuln_repo.get_all_fingerprints()
        open_fingerprints = self.vuln_repo.get_open_fingerprints()
        
        # 4️⃣ Identifica novas, existentes e corrigidas
        new_fingerprints = current_scan_fingerprints - db_fingerprints
        existing_fingerprints = current_scan_fingerprints & db_fingerprints
        fixed_fingerprints = open_fingerprints - current_scan_fingerprints
        
        # 🔥 CALCULAR REOPENED (vulnerabilidades que estavam FIXED e voltaram)
        reopened_fingerprints, reopened_count = self.vuln_repo.get_reopened_fingerprints_and_count(
            current_scan_fingerprints
        )
        
        logger.info(f"📊 Análise de correlação:")
        logger.info(f"   🆕 Novas: {len(new_fingerprints)}")
        logger.info(f"   ♻️  Existentes: {len(existing_fingerprints)}")
        logger.info(f"   🔄 Reabertas: {reopened_count}")
        logger.info(f"   ✅ Corrigidas: {len(fixed_fingerprints)}")
        
        # 5️⃣ Operações em massa
        
        # Inserir novas vulnerabilidades
        new_vulns = [v for v in parsed_data if v["fingerprint"] in new_fingerprints]
        if new_vulns:
            logger.info(f"💾 Inserindo {len(new_vulns)} novas vulnerabilidades...")
            self.vuln_repo.bulk_insert(new_vulns)
        
        # Atualizar last_seen das existentes
        if existing_fingerprints:
            logger.info(f"🔄 Atualizando {len(existing_fingerprints)} vulnerabilidades existentes...")
            self.vuln_repo.bulk_update_seen(list(existing_fingerprints), scan_date)
        
        # Reabrir vulnerabilidades que estavam FIXED
        if reopened_fingerprints:
            logger.info(f"🔄 Reabrindo {len(reopened_fingerprints)} vulnerabilidades...")
            self.vuln_repo.bulk_reopen(list(reopened_fingerprints), scan_date)
        
        # Marcar como FIXED as que sumiram do scan
        if fixed_fingerprints:
            logger.info(f"✅ Marcando {len(fixed_fingerprints)} vulnerabilidades como corrigidas...")
            self.vuln_repo.bulk_mark_fixed(current_scan_fingerprints, scan_date)
        
        # 6️⃣ Salva metadados COM TOTAL CORRETO
        metadata = ScanMetadata(
            filename=Path(file_path).name,
            scan_date=scan_date,
            total_vulns=total_importado,  # ✅ TOTAL DO EXCEL
            new_vulns=len(new_fingerprints),
            fixed_vulns=len(fixed_fingerprints),
            reopened_vulns=reopened_count  # ✅ AGORA CALCULA
        )
        self.scan_repo.create(metadata)
        
        logger.info(f"✅ Processamento concluído com sucesso!")
        logger.info(f"   📋 Total reportado pelo Nessus: {total_importado}")
        logger.info(f"   🆕 Novas: {len(new_fingerprints)}")
        logger.info(f"   🔄 Reabertas: {reopened_count}")
        logger.info(f"   ✅ Corrigidas: {len(fixed_fingerprints)}")