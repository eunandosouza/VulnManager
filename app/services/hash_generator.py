import hashlib

class HashGenerator:
    @staticmethod
    def generate_fingerprint(host: str, plugin_id: int, protocol: str, port: int) -> str:
        """
        Gera um SHA-256 único baseado nos campos chave.
        Normaliza strings para evitar duplicatas por formatação.
        """
        raw_str = f"{str(host).strip().lower()}|{plugin_id}|{str(protocol).strip().lower()}|{port}"
        return hashlib.sha256(raw_str.encode('utf-8')).hexdigest()
