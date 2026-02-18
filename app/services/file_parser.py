"""
Serviço de parsing de arquivos de scan (Excel/CSV)
"""
import pandas as pd
from typing import List, Dict
from datetime import datetime
from pathlib import Path

from app.services.hash_generator import HashGenerator
from app.utils.logger import logger


class FileParser:
    """Parser de arquivos de scan do Nessus"""
    
    @staticmethod
    def _parse_df(df: pd.DataFrame, file_path: str, scan_date: datetime) -> List[Dict]:
        """
        Processa o DataFrame e retorna lista de dicts de vulnerabilidades
        """
        total_linhas = len(df)
        logger.info(f"📊 Total de linhas no arquivo '{Path(file_path).name}': {total_linhas}")
        
        # Normaliza nomes de colunas (remove espaços, converte para maiúsculas)
        df.columns = df.columns.str.strip().str.upper()
        
        # Garante que colunas obrigatórias existem
        required_cols = ["HOST", "PLUGIN ID", "NAME", "RISK"]
        missing_cols = [col for col in required_cols if col not in df.columns]
        if missing_cols:
            raise ValueError(f"Colunas obrigatórias ausentes: {missing_cols}")
        
        # Trata colunas opcionais com valores padrão
        if "CVSS" not in df.columns:
            df["CVSS"] = 0.0
        else:
            df["CVSS"] = df["CVSS"].fillna(0.0).astype(float)
        
        if "PROTOCOL" not in df.columns:
            df["PROTOCOL"] = "tcp"
        else:
            df["PROTOCOL"] = df["PROTOCOL"].fillna("tcp").astype(str)
        
        if "PORT" not in df.columns:
            df["PORT"] = 0
        else:
            df["PORT"] = df["PORT"].fillna(0).astype(int)
        
        # Gera fingerprints
        logger.info(f"🔑 Gerando fingerprints...")
        df["fingerprint"] = df.apply(
            lambda row: HashGenerator.generate_fingerprint(
                host=str(row["HOST"]),
                plugin_id=int(row["PLUGIN ID"]),
                protocol=str(row["PROTOCOL"]),
                port=int(row["PORT"])
            ),
            axis=1
        )
        
        # Remove duplicatas baseado em fingerprint
        df_before_dedup = len(df)
        df_unique = df.drop_duplicates(subset=["fingerprint"], keep="first")
        duplicatas = df_before_dedup - len(df_unique)
        
        if duplicatas > 0:
            logger.warning(f"⚠️  {duplicatas} duplicatas removidas do arquivo")
        
        # Converte para lista de dicts
        logger.info(f"📦 Convertendo {len(df_unique)} registros para formato interno...")
        
        vulnerabilities = []
        for _, row in df_unique.iterrows():
            vuln_dict = {
                "fingerprint": row["fingerprint"],
                "host": str(row["HOST"]),
                "plugin_id": int(row["PLUGIN ID"]),
                "name": str(row["NAME"]),
                "risk": str(row["RISK"]),
                "protocol": str(row["PROTOCOL"]),
                "port": int(row["PORT"]),
                "cvss": float(row["CVSS"]),
                "first_seen": scan_date,
                "last_seen": scan_date,
                "status": "OPEN"
            }
            vulnerabilities.append(vuln_dict)
        
        logger.info(f"✅ Parse concluído: {len(vulnerabilities)} vulnerabilidades únicas")
        return vulnerabilities
    
    def parse_excel(self, file_path: str, scan_date: datetime) -> List[Dict]:
        """
        Faz parse de um arquivo Excel do Nessus
        
        Args:
            file_path: Caminho do arquivo Excel
            scan_date: Data do scan
            
        Returns:
            Lista de dicionários com dados das vulnerabilidades
        """
        logger.info(f"📄 Iniciando parse do arquivo Excel: {Path(file_path).name}")
        
        try:
            # Lê o Excel
            df = pd.read_excel(file_path)
            
            # Processa o DataFrame
            return FileParser._parse_df(df, file_path, scan_date)
            
        except Exception as e:
            logger.error(f"Erro ao fazer parse do arquivo Excel: {e}")
            raise
    
    def parse_csv(self, file_path: str, scan_date: datetime) -> List[Dict]:
        """
        Faz parse de um arquivo CSV do Nessus
        
        Args:
            file_path: Caminho do arquivo CSV
            scan_date: Data do scan
            
        Returns:
            Lista de dicionários com dados das vulnerabilidades
        """
        logger.info(f"📄 Iniciando parse do arquivo CSV: {Path(file_path).name}")
        
        try:
            # Lê o CSV
            df = pd.read_csv(file_path)
            
            # Processa o DataFrame
            return FileParser._parse_df(df, file_path, scan_date)
            
        except Exception as e:
            logger.error(f"Erro ao fazer parse do arquivo CSV: {e}")
            raise